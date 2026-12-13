// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Command bq-quarantine-replay reads quarantined rows from the BigQuery
// otel_quarantine table, either exported to a file (JSONL or JSON array,
// -input) or straight from the table (-bq-project and -bq-dataset), filters
// them by signal, error_code, and time window, reconstructs OTLP traces,
// logs, and metrics, and writes replayed OTLP JSON envelopes to an output
// stream or file, or sends them to an OTLP/HTTP receiver (-otlp-endpoint).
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
		inputPath      = fs.String("input", "-", "Path to quarantine JSONL or JSON array file ('-' for stdin)")
		outputPath     = fs.String("output", "-", "Path to write replayed OTLP JSONL ('-' for stdout)")
		signal         = fs.String("signal", "", "Optional comma-separated signal filter ('spans', 'logs', 'metrics')")
		errorCodes     = fs.String("error-code", "", "Optional comma-separated error_code filter (for example, 'OVERSIZE_ROW,ROW_ERROR')")
		sinceStr       = fs.String("since", "", "Optional inclusive lower bound on ingest_time (RFC3339)")
		untilStr       = fs.String("until", "", "Optional inclusive upper bound on ingest_time (RFC3339)")
		fetchGCS       = fs.Bool("fetch-gcs", false, "Fetch offloaded payload_ref objects from gs:// when raw_payload is empty")
		dryRun         = fs.Bool("dry-run", false, "Validate and count matching records without emitting output")
		bqProject      = fs.String("bq-project", "", "Read rows straight from BigQuery instead of -input: the project that holds -bq-dataset and runs the query job")
		bqDataset      = fs.String("bq-dataset", "", "BigQuery dataset that holds the quarantine table (with -bq-project)")
		bqTable        = fs.String("bq-table", quarantinereplay.DefaultQuarantineTable, "BigQuery quarantine table (with -bq-project and -bq-dataset)")
		bqLocation     = fs.String("bq-location", "", "BigQuery dataset/job location (optional; auto-detected from dataset metadata when empty)")
		otlpEndpoint   = fs.String("otlp-endpoint", "", "Send replayed batches to this OTLP/HTTP receiver instead of -output, for example 'http://localhost:4318'")
		rateLimit      = fs.Float64("rate-limit", 0, "Maximum records replayed per second (0 means no limit)")
		checkpointPath = fs.String("checkpoint-file", "", "File that records the run's progress; a rerun with the same file, source, and filters resumes after the last handled record (or replays the cursor ingest_time BigQuery bucket across all row_fp groups at least once when a legacy, empty-key, or boundary-group-mutated cursor whose saved (canonical_row_key, group_count, prefix_sha256, group_sha256) no longer matches is rewound, while earlier ingest_time values stay excluded and later ingest_time values proceed normally)")
	)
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
		return usage("unexpected arguments %q", fs.Args())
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
	case *rateLimit < 0 || math.IsNaN(*rateLimit) || math.IsInf(*rateLimit, 0):
		return usage("invalid -rate-limit %v: want a non-negative, finite number of records per second", *rateLimit)
	}
	src := quarantinereplay.BigQuerySource{Project: *bqProject, Dataset: *bqDataset, Table: *bqTable, Location: *bqLocation}
	if bqMode {
		if err := src.Validate(); err != nil {
			return usage("invalid BigQuery source: %v", err)
		}
	}

	opts := quarantinereplay.Options{Filter: filter}
	if *rateLimit > 0 {
		limiter, err := quarantinereplay.NewRateLimiter(*rateLimit)
		if err != nil {
			return usage("invalid -rate-limit: %v", err)
		}
		opts.RateLimiter = limiter
	}

	var otlpSink *quarantinereplay.OTLPHTTPSink
	if *otlpEndpoint != "" {
		s, err := quarantinereplay.NewOTLPHTTPSink(*otlpEndpoint, quarantinereplay.OTLPHTTPSinkOptions{})
		if err != nil {
			return usage("invalid -otlp-endpoint: %v", err)
		}
		defer s.Close()
		otlpSink = s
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
		fetcher, cleanup, err := quarantinereplay.NewGCSObjectFetcher(ctx, storageOpts...)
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

	var (
		sum quarantinereplay.Summary
		err error
	)
	if bqMode {
		sum, err = quarantinereplay.ReplayBigQuery(ctx, src, sink, opts, bqOpts...)
	} else {
		sum, err = quarantinereplay.Replay(ctx, in, sink, opts)
	}
	if deferredOut != nil && err == nil {
		if terr := deferredOut.truncateOnce(); terr != nil {
			_ = outCloser.Close()
			_, _ = fmt.Fprintf(stderr, "%v\n", terr)
			return 1
		}
	}
	if outCloser != nil {
		if cerr := outCloser.Close(); cerr != nil && err == nil {
			_, _ = fmt.Fprintf(stderr, "closing output %q: %v\n", *outputPath, cerr)
			return 1
		}
	}
	_, _ = fmt.Fprintf(
		stderr,
		"quarantine replay summary: total_read=%d matched=%d replayed_spans=%d replayed_logs=%d replayed_metrics=%d skipped_filtered=%d skipped_no_payload=%d failed_unmarshal=%d failed_export=%d skipped_checkpointed=%d\n",
		sum.TotalRead, sum.Matched, sum.ReplayedSpans, sum.ReplayedLogs, sum.ReplayedMetrics,
		sum.SkippedFiltered, sum.SkippedNoPayload, sum.FailedUnmarshal, sum.FailedExport, sum.SkippedCheckpointed,
	)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "quarantine replay completed with errors: %v\n", err)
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
// truncation runs so JSONWriterSink.writeEnvelope records startSize=0 for
// first-write partial-write rollback rather than the pre-truncation length.
type zeroSizeFileInfo struct {
	os.FileInfo
}

func (zeroSizeFileInfo) Size() int64 { return 0 }

// deferredTruncateFile wraps an eagerly opened non-checkpoint -output file
// (opened without O_TRUNC so bad paths fail fast at startup) and defers
// truncating a regular file to size 0 until the first record is written or a
// zero-record replay finishes without error. Startup, auth, or
// credential-universe failures therefore leave an existing output file intact.
type deferredTruncateFile struct {
	mu        sync.Mutex
	file      outputFile
	truncated bool
}

func newDeferredTruncateFile(f outputFile) *deferredTruncateFile {
	return &deferredTruncateFile{file: f}
}

func (w *deferredTruncateFile) truncateOnceLocked() error {
	if w.file == nil {
		return os.ErrClosed
	}
	if w.truncated {
		return nil
	}
	fi, err := w.file.Stat()
	if err != nil {
		return fmt.Errorf("stat output %q: %w", w.file.Name(), err)
	}
	if fi.Mode().IsRegular() {
		if err := w.file.Truncate(0); err != nil {
			return fmt.Errorf("truncating output %q: %w", w.file.Name(), err)
		}
		w.truncated = true
		if _, err := w.file.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("seeking output %q: %w", w.file.Name(), err)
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

func (w *deferredTruncateFile) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.truncateOnceLocked(); err != nil {
		return 0, err
	}
	return w.file.Write(p)
}

func (w *deferredTruncateFile) Name() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return ""
	}
	return w.file.Name()
}

func (w *deferredTruncateFile) Stat() (os.FileInfo, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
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
	if w.file == nil {
		return os.ErrClosed
	}
	if !w.truncated {
		return nil
	}
	return w.file.Truncate(size)
}

func (w *deferredTruncateFile) Seek(offset int64, whence int) (int64, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, os.ErrClosed
	}
	if !w.truncated {
		return 0, nil
	}
	return w.file.Seek(offset, whence)
}

func (w *deferredTruncateFile) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return os.ErrClosed
	}
	return w.file.Sync()
}

func (w *deferredTruncateFile) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	f := w.file
	w.file = nil
	return f.Close()
}
