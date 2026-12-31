// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Command bq-quarantine-replay reads quarantined rows from the BigQuery
// otel_quarantine table, either exported to a file (JSONL or JSON array,
// -input) or straight from the table (-bq-project and -bq-dataset), filters
// them by signal, error_code, and time window, reconstructs OTLP traces,
// logs, and metrics, and writes replayed OTLP JSON envelopes to an output
// stream or file, or sends them to an OTLP/HTTP or OTLP/gRPC receiver
// (-otlp-endpoint, -otlp-protocol, -batch-size).
// -otlp-header, -otlp-ca-file, -otlp-insecure, and -otlp-compression add
// request headers/metadata, a CA bundle, loopback-only unverified TLS, and gzip
// to that receiver's requests. -format=json prints the summary as one JSON
// object on stdout instead of the text line on stderr.
// -rate-limit paces the replay, and -checkpoint-file records its progress
// so that a crashed run can be rerun from where it stopped (or, for legacy,
// empty-key, or boundary-group-mutated BigQuery cursors whose saved
// (canonical_row_key, group_count, prefix_sha256, group_sha256) no longer
// matches, replay the cursor ingest_time bucket across all row_fp groups at
// least once while keeping earlier ingest_time values excluded and later
// ingest_time values proceeding normally).
//
// Exit status: 0 when every record was handled without error, 1 when the
// run failed or some records failed, and 2 for invalid flags.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
)

// bigQueryClientOptions and storageClientOptions return extra client options
// for the BigQuery source and Cloud Storage object fetcher. Tests point them at
// fake servers.
var (
	bigQueryClientOptions = func() []option.ClientOption { return nil }
	storageClientOptions  = func() []option.ClientOption { return nil }
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runContext(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, stdin, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bq-quarantine-replay", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		inputPath         = fs.String("input", "-", "Path to quarantine JSONL or JSON array file ('-' for stdin)")
		outputPath        = fs.String("output", "-", "Path to write replayed OTLP JSONL, one JSON envelope line per exported batch ('-' for stdout)")
		signal            = fs.String("signal", "", "Optional comma-separated signal filter ('spans', 'logs', 'metrics')")
		errorCodes        = fs.String("error-code", "", "Optional comma-separated error_code filter (for example, 'OVERSIZE_ROW,ROW_ERROR')")
		sinceStr          = fs.String("since", "", "Optional inclusive lower bound on ingest_time (RFC3339)")
		untilStr          = fs.String("until", "", "Optional inclusive upper bound on ingest_time (RFC3339)")
		fetchGCS          = fs.Bool("fetch-gcs", false, "Fetch offloaded payload_ref objects from gs:// when raw_payload is empty")
		gcsMaxObjectBytes = fs.Int64("gcs-max-object-bytes", quarantinereplay.DefaultGCSObjectMaxBytes, "Maximum GCS object size in bytes fetched by -fetch-gcs (must be > 0 and < math.MaxInt64)")
		gcsFetchTimeout   = fs.Duration("gcs-fetch-timeout", quarantinereplay.DefaultGCSObjectFetchTimeout, "Per-object timeout for GCS downloads performed by -fetch-gcs (must be > 0)")
		dryRun            = fs.Bool("dry-run", false, "Validate and count matching records without emitting output")
		bqProject         = fs.String("bq-project", "", "Read rows straight from BigQuery instead of -input: the project that holds -bq-dataset and runs the query job")
		bqDataset         = fs.String("bq-dataset", "", "BigQuery dataset that holds the quarantine table (with -bq-project)")
		bqTable           = fs.String("bq-table", quarantinereplay.DefaultQuarantineTable, "BigQuery quarantine table (with -bq-project and -bq-dataset)")
		bqLocation        = fs.String("bq-location", "", "BigQuery dataset/job location (optional; auto-detected from dataset metadata when empty)")
		otlpEndpoint      = fs.String("otlp-endpoint", "", "Send replayed batches to this OTLP receiver instead of -output (e.g. 'http://localhost:4318' for -otlp-protocol=http or 'https://collector.example.com:4317' for -otlp-protocol=grpc)")
		otlpProtocol      = fs.String("otlp-protocol", quarantinereplay.OTLPProtocolHTTP, "OTLP transport protocol for -otlp-endpoint: 'http' (binary protobuf over HTTP) or 'grpc' (OTLP/gRPC)")
		batchSize         = fs.Int("batch-size", quarantinereplay.DefaultBatchSize, "Maximum contiguous same-signal records coalesced per export batch (1..10000)")
		rateLimit         = fs.Float64("rate-limit", 0, "Maximum records replayed per second (0 means no limit)")
		checkpointPath    = fs.String(
			"checkpoint-file",
			"",
			"File that records the run's progress; a rerun with the same file, source, and filters "+
				"resumes after the last handled record (or replays the cursor ingest_time BigQuery "+
				"bucket across all row_fp groups at least once when a legacy, empty-key, or "+
				"boundary-group-mutated cursor whose saved (canonical_row_key, group_count, "+
				"prefix_sha256, group_sha256) no longer matches is rewound, while earlier "+
				"ingest_time values stay excluded and later ingest_time values proceed normally); "+
				"existing checkpoint paths must be regular files of at most 64 MiB "+
				"(symlinks, directories, FIFOs, and oversized files are refused)",
		)
	)
	var (
		otlpCAFile      = fs.String("otlp-ca-file", "", "PEM bundle of CA certificates that verifies a TLS -otlp-endpoint (https:// or gRPC host:port) instead of the system roots")
		otlpInsecure    = fs.Bool("otlp-insecure", false, "Skip TLS certificate verification for a TLS -otlp-endpoint; accepted only when its host is loopback (localhost, 127.0.0.0/8, or ::1)")
		otlpCompression = fs.String("otlp-compression", "", "Compression of -otlp-endpoint requests: 'gzip', or 'none' or empty for no compression")
		format          = fs.String("format", "text", "Summary format: text (a line on stderr) or json (one JSON object on stdout; needs -output set to a file, -otlp-endpoint, or -dry-run)")
		otlpHeaders     otlpHeaderFlag
	)
	fs.Var(&otlpHeaders, "otlp-header", "Extra HTTP header or outgoing gRPC metadata entry for every -otlp-endpoint request, as Name=Value; repeat the flag for more headers. ${NAME} or ${env:NAME} in the value is replaced with that environment variable, which keeps a credential out of the command line. Headers need a TLS -otlp-endpoint (https:// or gRPC host:port) or a loopback host")
	authFlags := cliauth.RegisterFlags(fs)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	usage := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, format+"\n", a...)
		return 2
	}
	if fs.NArg() > 0 {
		return usage("unexpected positional arguments (got %d)", fs.NArg())
	}
	if err := authFlags.Validate(); err != nil {
		return usage("%v", err)
	}

	if strings.TrimSpace(*signal) != "" {
		if _, err := quarantinereplay.ParseSignals(*signal); err != nil {
			_, _ = fmt.Fprintf(stderr, "invalid -signal %q: %v\n", *signal, err)
			return 2
		}
	}
	filter := quarantinereplay.Filter{
		Signal: strings.TrimSpace(*signal),
	}
	if strings.TrimSpace(*errorCodes) != "" {
		for _, part := range strings.Split(*errorCodes, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				filter.ErrorCodes = append(filter.ErrorCodes, trimmed)
			}
		}
	}
	if *sinceStr != "" {
		t, err := time.Parse(time.RFC3339, *sinceStr)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "invalid -since %q: %v\n", *sinceStr, err)
			return 2
		}
		filter.Since = t
	}
	if *untilStr != "" {
		t, err := time.Parse(time.RFC3339, *untilStr)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "invalid -until %q: %v\n", *untilStr, err)
			return 2
		}
		filter.Until = t
	}
	if err := filter.Validate(); err != nil {
		return usage("%v", err)
	}

	bqMode := *bqProject != "" || *bqDataset != ""
	switch {
	case bqMode && (*bqProject == "" || *bqDataset == ""):
		return usage("-bq-project and -bq-dataset must be set together")
	case bqMode && set["input"]:
		return usage("-input cannot be combined with -bq-project and -bq-dataset: choose one source")
	case !bqMode && set["bq-table"]:
		return usage("-bq-table needs -bq-project and -bq-dataset")
	case !bqMode && set["bq-location"]:
		return usage("-bq-location needs -bq-project and -bq-dataset")
	case *otlpEndpoint != "" && set["output"]:
		return usage("-output cannot be combined with -otlp-endpoint: choose one destination")
	case *otlpEndpoint != "" && *dryRun:
		return usage("-dry-run cannot be combined with -otlp-endpoint")
	case *checkpointPath != "" && *dryRun:
		return usage("-dry-run cannot be combined with -checkpoint-file: it would record records as handled without replaying them")
	case !*fetchGCS && set["gcs-max-object-bytes"]:
		return usage("-gcs-max-object-bytes needs -fetch-gcs")
	case !*fetchGCS && set["gcs-fetch-timeout"]:
		return usage("-gcs-fetch-timeout needs -fetch-gcs")
	case *gcsMaxObjectBytes <= 0 || *gcsMaxObjectBytes == math.MaxInt64:
		return usage("invalid -gcs-max-object-bytes %d: want a positive integer less than math.MaxInt64", *gcsMaxObjectBytes)
	case *gcsFetchTimeout <= 0:
		return usage("invalid -gcs-fetch-timeout %s: want a positive duration", *gcsFetchTimeout)
	case *batchSize < 1 || *batchSize > quarantinereplay.MaxBatchSize:
		return usage("invalid -batch-size %d: want an integer between 1 and %d", *batchSize, quarantinereplay.MaxBatchSize)
	case *rateLimit < 0 || math.IsNaN(*rateLimit) || math.IsInf(*rateLimit, 0):
		return usage("invalid -rate-limit %v: want a non-negative, finite number of records per second", *rateLimit)
	case *format != "text" && *format != "json":
		return usage("invalid -format %q: want text or json", *format)
	case *format == "json" && *otlpEndpoint == "" && !*dryRun && (*outputPath == "-" || *outputPath == ""):
		return usage("-format=json prints the summary on stdout, which would mix with the replayed records: set -output to a file, or use -otlp-endpoint or -dry-run")
	}
	sinkOpts, err := otlpFlagValues{
		endpoint:    *otlpEndpoint,
		protocol:    *otlpProtocol,
		headers:     otlpHeaders.specs,
		caFile:      *otlpCAFile,
		insecure:    *otlpInsecure,
		compression: *otlpCompression,
	}.sinkOptions(set)
	if err != nil {
		return usage("%v", err)
	}
	src := quarantinereplay.BigQuerySource{Project: *bqProject, Dataset: *bqDataset, Table: *bqTable, Location: *bqLocation}
	if bqMode {
		if err := src.Validate(); err != nil {
			return usage("invalid BigQuery source: %v", err)
		}
	}

	opts := quarantinereplay.Options{
		Filter:    filter,
		BatchSize: *batchSize,
	}
	if *rateLimit > 0 {
		limiter, err := quarantinereplay.NewRateLimiter(*rateLimit)
		if err != nil {
			return usage("invalid -rate-limit: %v", err)
		}
		opts.RateLimiter = limiter
	}

	var otlpSink quarantinereplay.Sink
	if *otlpEndpoint != "" {
		switch *otlpProtocol {
		case quarantinereplay.OTLPProtocolGRPC:
			s, err := quarantinereplay.NewOTLPGRPCSink(*otlpEndpoint, quarantinereplay.OTLPGRPCSinkOptions{
				Headers:            sinkOpts.Headers,
				RootCAs:            sinkOpts.RootCAs,
				InsecureSkipVerify: sinkOpts.InsecureSkipVerify,
				Compression:        sinkOpts.Compression,
			})
			if err != nil {
				return usage("invalid -otlp-endpoint: %v", err)
			}
			defer s.Close()
			otlpSink = s
		default:
			s, err := quarantinereplay.NewOTLPHTTPSink(*otlpEndpoint, sinkOpts)
			if err != nil {
				return usage("invalid -otlp-endpoint: %v", err)
			}
			defer s.Close()
			otlpSink = s
		}
	}

	in := stdin
	var inStat os.FileInfo
	source := "stdin"
	if !bqMode && *inputPath != "-" && *inputPath != "" {
		f, err := os.Open(*inputPath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "opening input %q: %v\n", *inputPath, err)
			return 1
		}
		defer func() { _ = f.Close() }()
		if st, err := f.Stat(); err == nil {
			inStat = st
		}
		in = f
		if abs, err := filepath.Abs(*inputPath); err == nil {
			source = "file:" + abs
		} else {
			source = "file:" + *inputPath
		}
	} else if !bqMode {
		if statter, ok := stdin.(interface{ Stat() (os.FileInfo, error) }); ok {
			if st, err := statter.Stat(); err == nil {
				inStat = st
			}
		}
	}
	if *checkpointPath != "" {
		opts.Checkpoint = &quarantinereplay.CheckpointConfig{Path: *checkpointPath}
		if !bqMode {
			// ReplayBigQuery names its source after the table itself.
			opts.Checkpoint.Source = source
		}
	}

	if *fetchGCS {
		storageOpts, closeStorageAuth, err := authFlags.StorageOptions(ctx, nil, storageClientOptions()...)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "initializing GCS authentication: %v\n", err)
			return 1
		}
		defer closeStorageAuth()
		fetcher, cleanup, err := quarantinereplay.NewGCSObjectFetcherWithOptions(
			ctx,
			quarantinereplay.GCSObjectFetcherOptions{
				MaxObjectBytes: *gcsMaxObjectBytes,
				FetchTimeout:   *gcsFetchTimeout,
			},
			storageOpts...,
		)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "initializing GCS object fetcher: %v\n", err)
			return 1
		}
		defer cleanup()
		opts.ObjectFetcher = fetcher
	}

	var bqOpts []option.ClientOption
	if bqMode {
		var closeBQAuth func()
		var bqAuthErr error
		bqOpts, closeBQAuth, bqAuthErr = authFlags.BigQueryRESTOptions(ctx, bigQueryClientOptions()...)
		if bqAuthErr != nil {
			_, _ = fmt.Fprintf(stderr, "initializing BigQuery authentication: %v\n", bqAuthErr)
			return 1
		}
		defer closeBQAuth()
	}

	var (
		sink        quarantinereplay.Sink
		outCloser   io.Closer
		deferredOut *deferredTruncateFile
	)
	switch {
	case *dryRun:
		sink = quarantinereplay.NewNopSink()
	case otlpSink != nil:
		sink = otlpSink
	default:
		out := stdout
		if *outputPath != "-" && *outputPath != "" {
			if inStat != nil && inStat.Mode().IsRegular() {
				if outStat, err := os.Stat(*outputPath); err == nil && os.SameFile(inStat, outStat) {
					return usage("-output %q must not refer to the same file as -input", *outputPath)
				}
			}
			flags := os.O_WRONLY | os.O_CREATE
			if opts.Checkpoint != nil {
				// A resumed run repairs any incomplete trailing line before
				// appending records written after the prior checkpoint.
				flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
			}
			f, err := os.OpenFile(*outputPath, flags, 0o600)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "creating output %q: %v\n", *outputPath, err)
				return 1
			}
			if opts.Checkpoint != nil {
				outCloser = f
				out = f
			} else {
				deferredOut = newDeferredTruncateFile(f)
				outCloser = deferredOut
				out = deferredOut
			}
		}
		sink = quarantinereplay.NewJSONWriterSink(out)
	}

	var sum quarantinereplay.Summary
	if bqMode {
		sum, err = quarantinereplay.ReplayBigQuery(ctx, src, sink, opts, bqOpts...)
	} else {
		sum, err = quarantinereplay.Replay(ctx, in, sink, opts)
	}
	outErr := finishReplayOutput(deferredOut, outCloser, *outputPath, err)
	return reportRun(*format, stdout, stderr, sum, err, outErr)
}

// finishReplayOutput finishes the output file after the replay. Tests
// replace it to fail.
var finishReplayOutput = finishOutput

// finishOutput truncates a deferred output file that a clean replay wrote
// nothing to, and closes the output file. runErr is the replay's own
// error; when it is set, a failure here is not reported on top of it.
func finishOutput(deferredOut *deferredTruncateFile, outCloser io.Closer, outputPath string, runErr error) error {
	if deferredOut != nil && runErr == nil {
		if terr := deferredOut.truncateOnce(); terr != nil {
			_ = outCloser.Close()
			return terr
		}
	}
	if outCloser != nil {
		if cerr := outCloser.Close(); cerr != nil && runErr == nil {
			return fmt.Errorf("closing output %q: %w", outputPath, cerr)
		}
	}
	return nil
}

// reportRun prints the summary and the run's error and returns the exit
// status. outErr is finishOutput's error. With -format=json the summary is
// printed in every case and carries the error; the text summary is left
// out when the output file could not be finished, as it always was.
func reportRun(format string, stdout, stderr io.Writer, sum quarantinereplay.Summary, runErr, outErr error) int {
	if format == "json" {
		if werr := writeSummaryJSON(stdout, sum, cmp.Or(runErr, outErr)); werr != nil {
			_, _ = fmt.Fprintf(stderr, "writing the summary: %v\n", werr)
			return 1
		}
	} else if outErr == nil {
		_, _ = fmt.Fprintf(
			stderr,
			"quarantine replay summary: total_read=%d matched=%d replayed_spans=%d replayed_logs=%d replayed_metrics=%d skipped_filtered=%d skipped_no_payload=%d failed_unmarshal=%d failed_export=%d skipped_checkpointed=%d\n",
			sum.TotalRead, sum.Matched, sum.ReplayedSpans, sum.ReplayedLogs, sum.ReplayedMetrics,
			sum.SkippedFiltered, sum.SkippedNoPayload, sum.FailedUnmarshal, sum.FailedExport, sum.SkippedCheckpointed,
		)
	}
	switch {
	case outErr != nil:
		_, _ = fmt.Fprintf(stderr, "%v\n", outErr)
		return 1
	case runErr != nil:
		_, _ = fmt.Fprintf(stderr, "quarantine replay completed with errors: %v\n", runErr)
		return 1
	}
	return 0
}

type outputFile interface {
	io.Writer
	io.Closer
	io.Seeker
	Name() string
	Stat() (os.FileInfo, error)
	Truncate(int64) error
	Sync() error
}

// zeroSizeFileInfo wraps a regular file's os.FileInfo before its deferred
// truncation or staged replacement runs so JSONWriterSink.writeEnvelope records
// startSize=0 for first-write rollback rather than the preexisting file length.
type zeroSizeFileInfo struct {
	os.FileInfo
}

func (zeroSizeFileInfo) Size() int64 { return 0 }

// deferredTruncateFile wraps an eagerly opened non-checkpoint -output file
// (opened without O_TRUNC so bad paths fail fast at startup) and preserves
// existing regular-file contents until either a non-empty record writes
// without error or a zero-record replay finishes cleanly. Output files are
// expected to have a single writer: on Linux and Windows, for non-empty
// regular single-link non-symlink targets without setuid/setgid/sticky bits in
// a writable directory, the first non-empty write stages in a sibling temp
// file after verifying UID, GID, mode, and ACL/xattr/SDDL parity, syncs,
// closes both handles, re-checks destination and temp identities and types
// (plus hard-link counts on Unix; on Windows hard-link counts are checked via
// the open target handle before staging because os.FileInfo does not expose
// link counts) right before atomically renaming into place, and reopens
// without O_APPEND (using O_NOFOLLOW|O_NONBLOCK on Unix). If a Stat,
// non-capability Chown/Chmod/ACL/xattr/SDDL check, write, sync, close, or
// pre-rename check fails, any verified staged temp file is removed without
// altering the original file; the original path is reopened for subsequent
// retries only when pre-rename verification confirmed the destination remained
// the same regular file. Capability/permission metadata mismatches, create-temp
// or rename fallback errors, platforms without staged ACL verification (such as
// darwin/BSD), zero-size targets, special mode bits, symlinks, hard links, and
// test outputFile fakes fall back to in-place writes.
type deferredTruncateFile struct {
	mu        sync.Mutex
	file      outputFile
	name      string
	truncated bool
	closed    bool
}

var (
	createTempOutput   = func(dir, pattern string) (outputFile, error) { return os.CreateTemp(dir, pattern) }
	closeOutputFile    = func(f outputFile) error { return f.Close() }
	lstatOutputFile    = os.Lstat
	removeStagedOutput = os.Remove
	renameStagedOutput = os.Rename
	reopenOutputFile   = reopenPlatformOutputFile
)

func newDeferredTruncateFile(f outputFile) *deferredTruncateFile {
	var name string
	if f != nil {
		name = f.Name()
	}
	return &deferredTruncateFile{file: f, name: name}
}

func (w *deferredTruncateFile) truncateOnceLocked() error {
	if w.closed || w.file == nil {
		return os.ErrClosed
	}
	if w.truncated {
		return nil
	}
	fi, err := w.file.Stat()
	if err != nil {
		return fmt.Errorf("stat output %q: %w", w.name, err)
	}
	if fi.Mode().IsRegular() {
		if err := w.file.Truncate(0); err != nil {
			return fmt.Errorf("truncating output %q: %w", w.name, err)
		}
		w.truncated = true
		if _, err := w.file.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("seeking output %q: %w", w.name, err)
		}
		return nil
	}
	w.truncated = true
	return nil
}

func (w *deferredTruncateFile) truncateOnce() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncateOnceLocked()
}

func reopenVerifiedOutput(name string, wantFI os.FileInfo) (outputFile, error) {
	rf, err := reopenOutputFile(name)
	if err != nil {
		return nil, err
	}
	gotFI, err := rf.Stat()
	if err != nil {
		_ = closeOutputFile(rf)
		return nil, err
	}
	if !gotFI.Mode().IsRegular() || !os.SameFile(wantFI, gotFI) {
		_ = closeOutputFile(rf)
		return nil, fmt.Errorf("output %q changed identity while reopening", name)
	}
	return rf, nil
}

func removeVerifiedStagedOutput(tmpName string, wantFI os.FileInfo) {
	if tmpName == "" || wantFI == nil {
		return
	}
	lfi, err := lstatOutputFile(tmpName)
	if err != nil || !lfi.Mode().IsRegular() || lfi.Mode()&os.ModeSymlink != 0 || !os.SameFile(wantFI, lfi) {
		return
	}
	_ = removeStagedOutput(tmpName)
}

func verifyPreRenamePaths(destName string, origDestFI os.FileInfo, tmpName string, stagedFI os.FileInfo) (bool, error) {
	tmpLFI, tmpErr := lstatOutputFile(tmpName)
	tmpIsOurs := tmpErr == nil && tmpLFI.Mode().IsRegular() && tmpLFI.Mode()&os.ModeSymlink == 0 && os.SameFile(stagedFI, tmpLFI)

	destLFI, err := lstatOutputFile(destName)
	if err != nil {
		return false, fmt.Errorf("verifying output %q before commit: %w", destName, err)
	}
	if !destLFI.Mode().IsRegular() || destLFI.Mode()&os.ModeSymlink != 0 || !os.SameFile(origDestFI, destLFI) {
		return false, fmt.Errorf("output %q changed identity before commit", destName)
	}
	if hasMultipleHardLinks(destLFI) {
		return true, fmt.Errorf("output %q gained extra hard links before commit", destName)
	}
	if tmpErr != nil {
		return true, fmt.Errorf("verifying staged output %q before commit: %w", destName, tmpErr)
	}
	if !tmpIsOurs {
		return true, fmt.Errorf("staged output %q changed identity before commit", destName)
	}
	if hasMultipleHardLinks(tmpLFI) {
		return true, fmt.Errorf("staged output %q gained extra hard links before commit", destName)
	}
	return true, nil
}

func (w *deferredTruncateFile) stageFirstRegularWriteLocked(p []byte, fi os.FileInfo) (bool, int, error) {
	osFile, ok := w.file.(*os.File)
	if !ok || w.name == "" || fi.Size() == 0 || !supportsStagedACLVerification() {
		return false, 0, nil
	}
	const specialModeBits = os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	if fi.Mode()&specialModeBits != 0 {
		return false, 0, nil
	}
	lfi, err := lstatOutputFile(w.name)
	if err != nil || !lfi.Mode().IsRegular() || lfi.Mode()&os.ModeSymlink != 0 || !os.SameFile(fi, lfi) {
		return false, 0, nil
	}
	if hasMultipleHardLinks(fi) || hasMultipleHardLinks(lfi) {
		return false, 0, nil
	}
	targetDir := filepath.Dir(w.name)
	tmp, err := createTempOutput(targetDir, ".bq-replay-tmp-*")
	if err != nil {
		// No staged data was written yet; fall back to direct in-place
		// write-before-truncate while w.file remains open and valid.
		return false, 0, nil
	}
	tmpName := tmp.Name()
	knownTmpFI, _ := lstatOutputFile(tmpName)
	cleanupTmp := func() {
		_ = closeOutputFile(tmp)
		if knownTmpFI == nil {
			_ = removeStagedOutput(tmpName)
			return
		}
		removeVerifiedStagedOutput(tmpName, knownTmpFI)
	}
	chownOK, err := chownStagingFile(tmp, fi)
	if err != nil {
		cleanupTmp()
		return true, 0, fmt.Errorf("matching staged output ownership %q: %w", w.name, err)
	}
	if !chownOK {
		cleanupTmp()
		return false, 0, nil
	}
	chmodder, ok := tmp.(interface{ Chmod(os.FileMode) error })
	if !ok {
		cleanupTmp()
		return false, 0, nil
	}
	wantPerm := fi.Mode().Perm()
	if cerr := chmodder.Chmod(wantPerm); cerr != nil {
		cleanupTmp()
		if isStagingMetadataCapabilityErr(cerr) {
			return false, 0, nil
		}
		return true, 0, fmt.Errorf("chmod staged output %q: %w", w.name, cerr)
	}
	preWriteFI, err := tmp.Stat()
	if err != nil {
		cleanupTmp()
		return true, 0, fmt.Errorf("stat staged output %q: %w", w.name, err)
	}
	knownTmpFI = preWriteFI
	if preWriteFI.Mode()&specialModeBits != 0 || preWriteFI.Mode().Perm() != wantPerm {
		cleanupTmp()
		return false, 0, nil
	}
	secOK, err := verifyStagedOutputSecurity(targetDir, osFile, fi, tmp, preWriteFI)
	if err != nil {
		cleanupTmp()
		return true, 0, fmt.Errorf("verifying staged output security %q: %w", w.name, err)
	}
	if !secOK {
		cleanupTmp()
		return false, 0, nil
	}
	n, werr := tmp.Write(p)
	if werr == nil && n < len(p) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		cleanupTmp()
		return true, 0, werr
	}
	if serr := tmp.Sync(); serr != nil {
		cleanupTmp()
		return true, 0, fmt.Errorf("syncing staged output %q: %w", w.name, serr)
	}
	stagedFI, err := tmp.Stat()
	if err != nil {
		cleanupTmp()
		return true, 0, fmt.Errorf("stat staged output %q: %w", w.name, err)
	}
	knownTmpFI = stagedFI
	if hasMultipleHardLinks(stagedFI) {
		cleanupTmp()
		return true, 0, fmt.Errorf("staged output %q gained extra hard links before commit", w.name)
	}
	if cerr := closeOutputFile(tmp); cerr != nil {
		removeVerifiedStagedOutput(tmpName, stagedFI)
		return true, 0, fmt.Errorf("closing staged output %q: %w", w.name, cerr)
	}
	if cerr := closeOutputFile(osFile); cerr != nil {
		removeVerifiedStagedOutput(tmpName, stagedFI)
		if rf, rerr := reopenVerifiedOutput(w.name, fi); rerr == nil {
			w.file = rf
		} else {
			w.file = nil
		}
		return true, 0, fmt.Errorf("closing output %q before commit: %w", w.name, cerr)
	}
	// Re-check both destination and staged temp identities and hard-link counts
	// right before rename. A single writer is expected; if another process
	// replaced or linked either path in the meantime, fail closed instead of
	// overwriting the newer file, and only reopen the destination when it still
	// matches our verified regular file.
	if reopenDest, verr := verifyPreRenamePaths(w.name, fi, tmpName, stagedFI); verr != nil {
		removeVerifiedStagedOutput(tmpName, stagedFI)
		if reopenDest {
			if rf, rerr := reopenVerifiedOutput(w.name, fi); rerr == nil {
				w.file = rf
			} else {
				w.file = nil
			}
		} else {
			w.file = nil
		}
		return true, 0, verr
	}
	if rerr := renameStagedOutput(tmpName, w.name); rerr != nil {
		removeVerifiedStagedOutput(tmpName, stagedFI)
		rf, oerr := reopenVerifiedOutput(w.name, fi)
		if oerr != nil {
			w.file = nil
			return true, 0, fmt.Errorf("replacing output %q: %w (reopening original output also failed: %w)", w.name, rerr, oerr)
		}
		w.file = rf
		return false, 0, nil
	}
	rf, err := reopenVerifiedOutput(w.name, stagedFI)
	if err != nil {
		w.file = nil
		return true, 0, fmt.Errorf("reopening committed output %q: %w", w.name, err)
	}
	if _, err := rf.Seek(int64(n), io.SeekStart); err != nil {
		_ = closeOutputFile(rf)
		w.file = nil
		return true, 0, fmt.Errorf("seeking committed output %q: %w", w.name, err)
	}
	w.file = rf
	w.truncated = true
	return true, n, nil
}

func (w *deferredTruncateFile) writeFirstLocked(p []byte) (int, error) {
	fi, err := w.file.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat output %q: %w", w.name, err)
	}
	if !fi.Mode().IsRegular() {
		w.truncated = true
		return w.file.Write(p)
	}
	if len(p) == 0 {
		if err := w.truncateOnceLocked(); err != nil {
			return 0, err
		}
		return w.file.Write(p)
	}
	if handled, n, err := w.stageFirstRegularWriteLocked(p, fi); handled {
		return n, err
	}
	n, werr := w.file.Write(p)
	if werr == nil && n < len(p) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		// When n == 0, w.file was neither truncated nor overwritten, so
		// existing bytes stay intact and rollback Truncate/Seek stay no-ops.
		// When n > 0, bytes 0..n were overwritten in place, so mark truncated
		// to let JSONWriterSink roll back to size 0 instead of leaving a
		// mixed prefix/tail file.
		if n > 0 {
			w.truncated = true
		}
		return n, werr
	}
	w.truncated = true
	if int64(n) < fi.Size() {
		if err := w.file.Truncate(int64(n)); err != nil {
			return n, fmt.Errorf("truncating output %q: %w", w.name, err)
		}
		if _, err := w.file.Seek(int64(n), io.SeekStart); err != nil {
			return n, fmt.Errorf("seeking output %q: %w", w.name, err)
		}
	}
	return n, nil
}

func (w *deferredTruncateFile) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return 0, os.ErrClosed
	}
	if !w.truncated {
		return w.writeFirstLocked(p)
	}
	return w.file.Write(p)
}

func (w *deferredTruncateFile) Name() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return ""
	}
	return w.name
}

func (w *deferredTruncateFile) Stat() (os.FileInfo, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return nil, os.ErrClosed
	}
	fi, err := w.file.Stat()
	if err != nil {
		return nil, err
	}
	if !w.truncated && fi.Mode().IsRegular() {
		return zeroSizeFileInfo{FileInfo: fi}, nil
	}
	return fi, nil
}

func (w *deferredTruncateFile) Truncate(size int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return os.ErrClosed
	}
	if !w.truncated {
		return nil
	}
	if w.file == nil {
		return os.ErrClosed
	}
	return w.file.Truncate(size)
}

func (w *deferredTruncateFile) Seek(offset int64, whence int) (int64, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	if !w.truncated {
		return 0, nil
	}
	if w.file == nil {
		return 0, os.ErrClosed
	}
	return w.file.Seek(offset, whence)
}

func (w *deferredTruncateFile) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return os.ErrClosed
	}
	return w.file.Sync()
}

func (w *deferredTruncateFile) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	f := w.file
	w.file = nil
	if f == nil {
		return nil
	}
	return f.Close()
}
