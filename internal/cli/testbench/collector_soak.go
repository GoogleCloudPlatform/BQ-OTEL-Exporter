// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pmetric/pmetricotlp"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"gopkg.in/yaml.v3"
)

const (
	collectorStartupTimeout          = 20 * time.Second
	collectorShutdownTimeout         = 30 * time.Second
	collectorMaxDiagBytes            = 64 * 1024
	collectorMaxPendingDiagLineBytes = 256 * 1024
	linuxUserHZ                      = 100.0
	maxCollectorEnvExpansionDepth    = 16
)

var collectorMinDrainTimeout = 15 * time.Second

type collectorEndpointOverride struct {
	otlpAddr       string
	extraOTLPAddrs []string
	healthAddr     string
	metricsHost    string
	metricsPort    int
	storageRoot    string
	useBQFake      bool
	fakeGRPCURL    string
	fakeRESTURL    string
	dryRun         bool
}

type ephemeralTableSpec struct {
	signal              string
	exporterID          string
	table               string
	provisionsDedupView bool
	destOpts            schema.DestinationOptions
}

type collectorRewriteMeta struct {
	hasHealthCheck                   bool
	healthCheckPath                  string
	activePipelineKey                string
	activeExporterID                 string
	activeExporterDiagnosticID       string
	activeExporterBodyEnvSourced     bool
	sqConfmapNullSizers              collectorSQConfmapNullSizers
	effectiveTable                   string
	effectiveEndpoint                bigqueryexporter.EndpointConfig
	effectiveCredentials             bigqueryexporter.CredentialsConfig
	effectiveKMSKeyName              string
	effectiveLabels                  map[string]string
	effectiveRedaction               bool
	effectiveRedactionConfig         bigqueryexporter.RedactionConfig
	effectiveBackpressure            bool
	effectiveStreamPoolSize          int
	effectiveConnectionPoolSize      int
	effectiveMaxInflightRequests     int
	effectiveMaxRequestBytes         int
	extraOTLPAddrs                   []string
	batchProcessorTimeout            time.Duration
	batchProcessorSendSize           int
	queueBatchFlushTimeout           time.Duration
	queueBatchMinItems               int
	effectiveLogsLogNameAttr         string
	effectiveLogsInsertIDAttr        string
	effectiveLogsSynthesizeInsertID  bool
	pipelineAltersIdentityKeys       bool
	pipelineModifiesNonIdentityAttrs bool
	canSimulateNonIdentityAttrs      bool
	nonIdentityAttrOps               []collectorAttrOp
	rawCredentialSecrets             []string
	destinationTables                []ephemeralTableSpec
	ephemeralTables                  []ephemeralTableSpec
}

func (m collectorRewriteMeta) exporterDiagnosticID() string {
	if m.activeExporterDiagnosticID != "" {
		return m.activeExporterDiagnosticID
	}
	return m.activeExporterID
}

type collectorBatchWaitConfig struct {
	batchProcTimeout       time.Duration
	batchProcSendSize      int
	queueBatchFlushTimeout time.Duration
	queueBatchMinItems     int
}

type collectorMetricsSample struct {
	Telemetry                TelemetrySnapshot
	QueueSize                int64
	InflightRequests         int64
	Sent                     int64
	HasSentMetric            bool
	HasAppendBytesMetric     bool
	SendFailed               int64
	EnqueueFailed            int64
	RejectedRequestPermanent int64
	RejectedRowError         int64
	RejectedOffloadPermanent int64
	HeapAllocBytes           uint64
}

const (
	maxDroppedPEMTailBytes     = 1024
	overlongCarryReserveBytes  = 64
	overlongFreshPrefixBytes   = 4096
	overlongQuoteRollCapBytes  = 256
	overlongQuoteRollKeepBytes = 40
)

type diagOpenQuoteKind uint8

const (
	diagOpenQuoteNone diagOpenQuoteKind = iota
	diagOpenQuotePlain
	diagOpenQuoteEscaped
	diagOpenQuoteEscapedLogfmt
)

func (k diagOpenQuoteKind) isEscaped() bool {
	return k == diagOpenQuoteEscaped || k == diagOpenQuoteEscapedLogfmt
}

type diagQuoteBarrier struct {
	pos               int
	enterLogfmtKnown  bool
	enterLogfmtQuoted bool
	untypedInherit    bool
}

type diagPreMatchedEntry struct {
	matched         bool
	firstMetaID     int32
	hasSafePrefix   bool
	safeCleanPrefix string
}

type diagOmittedRange struct {
	start        int
	end          int
	exitQuote    diagOpenQuoteKind
	exitLogfmt   bool
	omittedCross []overlongLineMatchResult
	preMatched   [][]diagPreMatchedEntry
}

type logfmtQuoteTrackerPhase uint8

const (
	logfmtOuterExpectSpaceOrKey logfmtQuoteTrackerPhase = iota
	logfmtOuterReadingKey
	logfmtOuterKeyBracketStart
	logfmtOuterKeyBracketDigits
	logfmtOuterKeyExpectEq
	logfmtOuterExpectVal
	logfmtOuterQuoted
	logfmtOuterInUnquoted
	logfmtOuterNeedSpace
	logfmtOuterPendingCloseQuote
	logfmtOuterInvalid
)

type overlongQuotedSecretTracker struct {
	plainOpen                bool
	escapedOpen              bool
	escapedLogfmt            bool
	plainEsc                 bool
	escBSMod4                uint8
	escSawBS                 bool
	pendingBareCloseCheck    uint8
	bareCloseTailActive      bool
	bareCloseTailHasKV       bool
	bareCloseTailHasEmptyVal bool
	closedByLogfmtTail       bool
	exitLogfmtQuoted         bool
	logfmtPhase              logfmtQuoteTrackerPhase
	logfmtEsc                bool
	logfmtTrailingCR         bool
	plainRoll                [overlongQuoteRollCapBytes]byte
	plainRollLen             int
	escapedRoll              [overlongQuoteRollCapBytes]byte
	escapedRollLen           int
}

func (t *overlongQuotedSecretTracker) invalidateLogfmt() {
	t.logfmtPhase = logfmtOuterInvalid
	t.logfmtEsc = false
	t.logfmtTrailingCR = false
	t.bareCloseTailActive = false
	t.bareCloseTailHasKV = false
	t.bareCloseTailHasEmptyVal = false
}

func (t *overlongQuotedSecretTracker) stepLogfmtByte(b byte) {
	if t.logfmtTrailingCR {
		t.logfmtTrailingCR = false
		t.logfmtPhase = logfmtOuterInvalid
		return
	}
	switch t.logfmtPhase {
	case logfmtOuterInvalid:
		return
	case logfmtOuterExpectSpaceOrKey:
		if b == ' ' || b == '\t' {
			return
		}
		if b == '\r' {
			t.logfmtTrailingCR = true
			return
		}
		if isLogfmtKeyByte(b) {
			t.logfmtPhase = logfmtOuterReadingKey
			return
		}
		t.logfmtPhase = logfmtOuterInvalid
	case logfmtOuterReadingKey:
		if b == '=' {
			t.logfmtPhase = logfmtOuterExpectVal
			return
		}
		if b == '[' {
			t.logfmtPhase = logfmtOuterKeyBracketStart
			return
		}
		if !isLogfmtKeyByte(b) {
			t.logfmtPhase = logfmtOuterInvalid
		}
	case logfmtOuterKeyBracketStart:
		if b >= '0' && b <= '9' {
			t.logfmtPhase = logfmtOuterKeyBracketDigits
			return
		}
		t.logfmtPhase = logfmtOuterInvalid
	case logfmtOuterKeyBracketDigits:
		if b >= '0' && b <= '9' {
			return
		}
		if b == ']' {
			t.logfmtPhase = logfmtOuterKeyExpectEq
			return
		}
		t.logfmtPhase = logfmtOuterInvalid
	case logfmtOuterKeyExpectEq:
		if b == '=' {
			t.logfmtPhase = logfmtOuterExpectVal
			return
		}
		t.logfmtPhase = logfmtOuterInvalid
	case logfmtOuterExpectVal:
		if b == '"' {
			t.logfmtPhase = logfmtOuterQuoted
			t.logfmtEsc = false
			return
		}
		if b == ' ' || b == '\t' {
			if t.bareCloseTailActive {
				t.bareCloseTailHasEmptyVal = true
			}
			t.logfmtPhase = logfmtOuterExpectSpaceOrKey
			return
		}
		if b == '\r' || b == '{' || b == '}' || b == '\\' {
			t.logfmtPhase = logfmtOuterInvalid
			return
		}
		if t.bareCloseTailActive {
			t.bareCloseTailHasKV = true
		}
		t.logfmtPhase = logfmtOuterInUnquoted
	case logfmtOuterQuoted:
		if t.logfmtEsc {
			t.logfmtEsc = false
			return
		}
		if b == '\\' {
			t.logfmtEsc = true
			return
		}
		if b == '"' {
			if t.bareCloseTailActive {
				t.bareCloseTailHasKV = true
			}
			t.logfmtPhase = logfmtOuterNeedSpace
		}
	case logfmtOuterInUnquoted:
		if b == ' ' || b == '\t' {
			t.logfmtPhase = logfmtOuterExpectSpaceOrKey
			return
		}
		if b == '\r' {
			t.logfmtTrailingCR = true
			return
		}
		if b == '"' || b == '{' || b == '}' || b == '\\' {
			t.logfmtPhase = logfmtOuterInvalid
		}
	case logfmtOuterNeedSpace:
		if b == ' ' || b == '\t' {
			t.logfmtPhase = logfmtOuterExpectSpaceOrKey
			return
		}
		if b == '\r' {
			t.logfmtTrailingCR = true
			return
		}
		t.logfmtPhase = logfmtOuterInvalid
	case logfmtOuterPendingCloseQuote:
		if t.logfmtEsc {
			t.logfmtEsc = false
			return
		}
		if b == '\\' {
			t.logfmtEsc = true
			return
		}
		if b == '"' {
			t.logfmtPhase = logfmtOuterNeedSpace
		}
	}
}

func (t *overlongQuotedSecretTracker) resetLogfmtForNewLine() {
	t.logfmtEsc = false
	t.logfmtTrailingCR = false
	switch t.quote() {
	case diagOpenQuoteNone:
		t.logfmtPhase = logfmtOuterExpectSpaceOrKey
	case diagOpenQuoteEscapedLogfmt:
		t.logfmtPhase = logfmtOuterPendingCloseQuote
	default:
		t.logfmtPhase = logfmtOuterInvalid
	}
}

func (t *overlongQuotedSecretTracker) resolveEndOfLine() {
	t.closedByLogfmtTail = false
	closedFromLogfmtTail := t.escapedOpen &&
		t.escapedLogfmt &&
		t.bareCloseTailActive &&
		!t.bareCloseTailHasEmptyVal &&
		t.bareCloseTailHasKV &&
		(t.logfmtPhase == logfmtOuterInUnquoted ||
			t.logfmtPhase == logfmtOuterNeedSpace ||
			t.logfmtPhase == logfmtOuterExpectSpaceOrKey)
	if t.escapedOpen && (t.pendingBareCloseCheck == 1 || closedFromLogfmtTail) {
		t.escapedOpen = false
		t.escapedLogfmt = false
		t.escBSMod4 = 0
		t.escSawBS = false
		t.escapedRollLen = 0
		if closedFromLogfmtTail {
			t.closedByLogfmtTail = true
		}
	}
	t.pendingBareCloseCheck = 0
	t.bareCloseTailActive = false
	t.bareCloseTailHasKV = false
	t.bareCloseTailHasEmptyVal = false
	t.exitLogfmtQuoted = !t.closedByLogfmtTail && (t.logfmtPhase == logfmtOuterQuoted || t.logfmtPhase == logfmtOuterPendingCloseQuote)
	t.resetLogfmtForNewLine()
}

func (t *overlongQuotedSecretTracker) reset(quote diagOpenQuoteKind) {
	t.resetWithLogfmt(quote, quote == diagOpenQuoteEscapedLogfmt)
}

func (t *overlongQuotedSecretTracker) resetWithLogfmt(quote diagOpenQuoteKind, logfmtQuoted bool) {
	t.plainOpen = quote == diagOpenQuotePlain
	t.escapedOpen = quote.isEscaped()
	t.escapedLogfmt = quote == diagOpenQuoteEscapedLogfmt
	t.plainEsc = false
	t.escBSMod4 = 0
	t.escSawBS = false
	t.pendingBareCloseCheck = 0
	t.bareCloseTailActive = false
	t.bareCloseTailHasKV = false
	t.bareCloseTailHasEmptyVal = false
	t.closedByLogfmtTail = false
	t.exitLogfmtQuoted = (quote == diagOpenQuoteEscapedLogfmt) || (quote == diagOpenQuoteNone && logfmtQuoted)
	t.resetLogfmtForNewLine()
	if quote == diagOpenQuoteNone && logfmtQuoted {
		t.logfmtPhase = logfmtOuterQuoted
	}
	t.plainRollLen = 0
	t.escapedRollLen = 0
}

func (t *overlongQuotedSecretTracker) finishLine() {
	t.resolveEndOfLine()
}

func (t *overlongQuotedSecretTracker) quote() diagOpenQuoteKind {
	if t.plainOpen {
		return diagOpenQuotePlain
	}
	if t.escapedOpen {
		if t.escapedLogfmt {
			return diagOpenQuoteEscapedLogfmt
		}
		return diagOpenQuoteEscaped
	}
	return diagOpenQuoteNone
}

func appendOverlongRollByte(roll *[overlongQuoteRollCapBytes]byte, rollLen *int, b byte) {
	if isHorizontalOrVerticalSpace(b) || b == '\r' {
		b = ' '
		if *rollLen > 0 && roll[*rollLen-1] == ' ' {
			return
		}
	}
	if *rollLen >= len(roll) {
		keep := overlongQuoteRollKeepBytes
		copy(roll[:keep], roll[*rollLen-keep:*rollLen])
		*rollLen = keep
	}
	roll[*rollLen] = b
	*rollLen++
}

func isOverlongSecretKeyLastByte(b byte) bool {
	switch b {
	case 'y', 'd', 't', 'l', 'n', 'e':
		return true
	default:
		return false
	}
}

func canMatchOverlongOpenAtRollEnd(roll []byte, escaped bool) bool {
	minLen := 2
	if escaped {
		minLen = 3
	}
	if len(roll) < minLen {
		return false
	}
	idx := len(roll) - minLen
	switch roll[idx] {
	case ' ':
		if idx == 0 {
			return false
		}
		if roll[idx-1] != ':' {
			return roll[idx-1] == 'e' || roll[idx-1] == 's'
		}
		idx--
		fallthrough
	case ':':
		if idx == 0 {
			return false
		}
		beforeColon := idx - 1
		if roll[beforeColon] == 'e' || roll[beforeColon] == 's' {
			return true
		}
		if roll[beforeColon] == ' ' {
			if beforeColon == 0 {
				return false
			}
			beforeColon--
		}
		if escaped {
			return beforeColon >= 2 && roll[beforeColon] == '"' && roll[beforeColon-1] == '\\' && isOverlongSecretKeyLastByte(roll[beforeColon-2])
		}
		return beforeColon >= 1 && roll[beforeColon] == '"' && isOverlongSecretKeyLastByte(roll[beforeColon-1])
	default:
		return false
	}
}

func (t *overlongQuotedSecretTracker) matchOpenPlain() bool {
	roll := t.plainRoll[:t.plainRollLen]
	if len(roll) < 2 {
		return false
	}
	prev := roll[len(roll)-2]
	return (prev == ':' || prev == ' ') && canMatchOverlongOpenAtRollEnd(roll, false) && reDiagOverlongOpenPlain.Match(roll)
}

func (t *overlongQuotedSecretTracker) matchOpenEscaped() bool {
	roll := t.escapedRoll[:t.escapedRollLen]
	if len(roll) < 3 {
		return false
	}
	return roll[len(roll)-2] == '\\' && canMatchOverlongOpenAtRollEnd(roll, true) && reDiagOverlongOpenEscaped.Match(roll)
}

func repeatedByteRunLen(b []byte) int {
	if len(b) < 16 || b[1] != b[0] || b[15] != b[0] {
		return 1
	}
	step := 1
	for step < len(b) {
		next := min(len(b), step*2)
		if !bytes.Equal(b[:next-step], b[step:next]) {
			break
		}
		step = next
	}
	return step
}

func repeatedStringByteRunLen(s string) int {
	if len(s) < 16 || s[1] != s[0] || s[15] != s[0] {
		return 1
	}
	step := 1
	for step < len(s) {
		next := min(len(s), step*2)
		if s[:next-step] != s[step:next] {
			break
		}
		step = next
	}
	return step
}

func (t *overlongQuotedSecretTracker) feed(data []byte) {
	const (
		rollPeriod = overlongQuoteRollCapBytes - overlongQuoteRollKeepBytes
		rollTail   = overlongQuoteRollCapBytes + 1
	)
	nextQuote := -2
	nextBS := -2
	nonSkipUntil := 0
	nextNL := -2
	for i := 0; i < len(data); {
		if t.plainOpen && t.escapedOpen && !t.plainEsc && !t.escSawBS && t.pendingBareCloseCheck != 1 &&
			(t.logfmtPhase == logfmtOuterInvalid || (t.logfmtPhase == logfmtOuterQuoted && !t.logfmtEsc) || (t.logfmtPhase == logfmtOuterPendingCloseQuote && !t.logfmtEsc)) &&
			data[i] != '"' && data[i] != '\\' && data[i] != '\n' {
			if nextQuote != -1 && (nextQuote == -2 || nextQuote < i) {
				if rel := bytes.IndexByte(data[i:], '"'); rel >= 0 {
					nextQuote = i + rel
				} else {
					nextQuote = -1
				}
			}
			if nextBS != -1 && (nextBS == -2 || nextBS < i) {
				if rel := bytes.IndexByte(data[i:], '\\'); rel >= 0 {
					nextBS = i + rel
				} else {
					nextBS = -1
				}
			}
			if nextNL != -1 && (nextNL == -2 || nextNL < i) {
				if rel := bytes.IndexByte(data[i:], '\n'); rel >= 0 {
					nextNL = i + rel
				} else {
					nextNL = -1
				}
			}
			nextStop := -1
			if nextQuote >= 0 {
				nextStop = nextQuote
			}
			if nextBS >= 0 && (nextStop < 0 || nextBS < nextStop) {
				nextStop = nextBS
			}
			if nextNL >= 0 && (nextStop < 0 || nextNL < nextStop) {
				nextStop = nextNL
			}
			if nextStop < 0 {
				return
			}
			i = nextStop
			continue
		}
		b := data[i]
		if b == '\n' {
			t.plainEsc = false
			t.escBSMod4 = 0
			t.escSawBS = false
			appendOverlongRollByte(&t.plainRoll, &t.plainRollLen, b)
			appendOverlongRollByte(&t.escapedRoll, &t.escapedRollLen, b)
			t.resolveEndOfLine()
			i++
			continue
		}
		t.closedByLogfmtTail = false
		if i >= nonSkipUntil && t.pendingBareCloseCheck != 1 && len(data)-i >= 16 && data[i+1] == b && data[i+15] == b {
			if isHorizontalOrVerticalSpace(b) || b == '\r' {
				if run := repeatedByteRunLen(data[i:]); run > 2 {
					i += run - 2
				} else {
					nonSkipUntil = i + run
				}
			} else if b != '"' && b != '\n' && len(data)-i > rollTail+rollPeriod && data[i+rollTail] == b && data[i+rollTail+rollPeriod] == b {
				run := repeatedByteRunLen(data[i:])
				if run > rollTail+rollPeriod {
					// rollPeriod (216) divides both 2 and 4 while rollTail (257) > overlongQuoteRollCapBytes,
					// so skipping a multiple of rollPeriod preserves roll wrap phase, plainEsc, escBSMod4, and logfmtEsc.
					skip := ((run - rollTail) / rollPeriod) * rollPeriod
					i += skip
					continue
				}
				nonSkipUntil = i + run
			}
		}

		t.stepLogfmtByte(b)

		if t.escapedOpen && t.pendingBareCloseCheck == 1 {
			switch b {
			case ' ', '\t', '\r':
				// Tentatively wait across trailing spaces after the first bare quote on the line.
			case '}', ',', ']':
				t.escapedOpen = false
				t.escapedLogfmt = false
				t.escBSMod4 = 0
				t.escSawBS = false
				t.escapedRollLen = 0
				t.pendingBareCloseCheck = 0
				t.bareCloseTailActive = false
				t.bareCloseTailHasKV = false
				t.bareCloseTailHasEmptyVal = false
			default:
				// Bare quote was inside an embedded JSON key/string or trailing logfmt pairs rather than JSON close;
				// keep escapedOpen armed for the rest of the line unless closed at EOL via valid logfmt tail.
				t.pendingBareCloseCheck = 2
			}
		}

		wasPlainOpen := t.plainOpen
		wasEscapedOpen := t.escapedOpen

		if !wasPlainOpen {
			appendOverlongRollByte(&t.plainRoll, &t.plainRollLen, b)
		}
		appendOverlongRollByte(&t.escapedRoll, &t.escapedRollLen, b)

		if wasPlainOpen {
			if t.plainEsc {
				t.plainEsc = false
			} else {
				switch b {
				case '\\':
					t.plainEsc = true
				case '"':
					t.plainOpen = false
					t.plainRollLen = 0
					// Preserve closing `"` so a contiguous `"secret_key":"..."` opener starting here still matches.
					appendOverlongRollByte(&t.plainRoll, &t.plainRollLen, '"')
				}
			}
		} else if b == '"' && t.matchOpenPlain() {
			t.plainOpen = true
			t.plainEsc = false
			t.plainRollLen = 0
		}

		if wasEscapedOpen {
			switch b {
			case '\\':
				t.escBSMod4 = (t.escBSMod4 + 1) & 3
				t.escSawBS = true
			case '"':
				switch t.escBSMod4 {
				case 3:
					// Three (mod 4) backslashes + '"' is an escaped inner quote (\\\").
					t.escBSMod4 = 0
					t.escSawBS = false
				case 1:
					// Odd mod-4 == 1 (`\"`) is an actual JSON-escaped closing quote unless a bare `"` already
					// ended the outer escaped string earlier on this line (avoid false close inside tail k="...\"...").
					t.escBSMod4 = 0
					t.escSawBS = false
					if t.pendingBareCloseCheck != 0 {
						break
					}
					t.escapedOpen = false
					t.escapedLogfmt = false
					t.pendingBareCloseCheck = 0
					t.bareCloseTailActive = false
					t.bareCloseTailHasKV = false
					t.bareCloseTailHasEmptyVal = false
					if t.matchOpenEscaped() {
						t.escapedOpen = true
						t.escapedLogfmt = t.logfmtPhase == logfmtOuterQuoted || t.logfmtPhase == logfmtOuterPendingCloseQuote
						t.escapedRollLen = 0
					}
				default:
					// Bare quote (0 or even backslashes): allow outer fallback close on the first bare
					// quote when followed by optional spaces + '}', ',', ']', EOL, or valid logfmt tail.
					t.escBSMod4 = 0
					t.escSawBS = false
					if t.pendingBareCloseCheck == 0 {
						t.pendingBareCloseCheck = 1
						if t.escapedLogfmt && t.logfmtPhase == logfmtOuterNeedSpace {
							t.bareCloseTailActive = true
							t.bareCloseTailHasKV = false
							t.bareCloseTailHasEmptyVal = false
						}
					}
				}
			default:
				t.escBSMod4 = 0
				t.escSawBS = false
			}
		} else if b == '"' && t.matchOpenEscaped() {
			t.escapedOpen = true
			t.escapedLogfmt = t.logfmtPhase == logfmtOuterQuoted || t.logfmtPhase == logfmtOuterPendingCloseQuote
			t.escBSMod4 = 0
			t.escSawBS = false
			t.pendingBareCloseCheck = 0
			t.bareCloseTailActive = false
			t.bareCloseTailHasKV = false
			t.bareCloseTailHasEmptyVal = false
			t.escapedRollLen = 0
		}
		i++
	}
}

type overlongBearerPhase uint8

const (
	overlongBearerNone overlongBearerPhase = iota
	overlongBearerIntroWord
	overlongBearerSep
	overlongBearerToken
	overlongBearerFoldGap
)

type overlongHeaderOnlyPhase uint8

const (
	overlongHeaderOnlyNone overlongHeaderOnlyPhase = iota
	overlongHeaderOnlyTrailingWS
	overlongHeaderOnlyTrailingCR
)

type overlongBackslashPhase uint8

const (
	overlongBSNone overlongBackslashPhase = iota
	overlongBSLineStart
	overlongBSSep
	overlongBSToken
	overlongBSFoldGap
	overlongBSIntro
)

type overlongBearerTracker struct {
	phase                      overlongBearerPhase
	tokenBytes                 int
	minFoldBytes               int
	carry                      string
	hist                       string
	atLineStart                bool
	atIndentOnly               bool
	startPendingBearer         bool
	startPendingBearerFold     bool
	startPendingBearerFoldMin  uint8
	trackingStartFold          bool
	startFoldCompleted         bool
	startPendingExplicit       bool
	startPendingAuthHeaderOnly bool
	canStartBearer             bool
	canStartPendingBearer      bool
	introExplicit              bool
	sepAllowsPendingBearer     bool
	sepExplicit                bool
	foldGapPendingBearer       bool
	foldGapPendingExplicit     bool
	headerOnlyState            overlongHeaderOnlyPhase
	pendingBS                  overlongBackslashPhase
	pendingBSCount             uint8
}

func (t *overlongBearerTracker) reset(pendingBearer, pendingBearerFold bool, pendingBearerFoldMin uint8, pendingExplicitBearer, pendingExplicitAuthHeaderOnly bool) {
	t.phase = overlongBearerNone
	t.tokenBytes = 0
	t.minFoldBytes = 8
	t.carry = ""
	t.hist = ""
	t.atLineStart = true
	t.atIndentOnly = true
	t.startPendingBearer = pendingBearer
	t.startPendingBearerFold = pendingBearerFold
	t.startPendingBearerFoldMin = pendingBearerFoldMin
	t.trackingStartFold = false
	t.startFoldCompleted = false
	t.startPendingExplicit = pendingBearer && pendingExplicitBearer
	t.startPendingAuthHeaderOnly = !pendingBearer && !pendingBearerFold && pendingExplicitAuthHeaderOnly
	t.canStartBearer = true
	t.canStartPendingBearer = true
	t.introExplicit = false
	t.sepAllowsPendingBearer = false
	t.sepExplicit = false
	t.foldGapPendingBearer = false
	t.foldGapPendingExplicit = false
	t.headerOnlyState = overlongHeaderOnlyNone
	t.pendingBS = overlongBSNone
	t.pendingBSCount = 0
}

func (t *overlongBearerTracker) resetAfterMidLinePEM() {
	completed := t.startFoldCompleted
	t.reset(false, false, 0, false, false)
	t.startFoldCompleted = completed
}

func (t *overlongBearerTracker) explicitAuthHeaderOnlyEligible() bool {
	return (t.headerOnlyState == overlongHeaderOnlyTrailingWS || t.headerOnlyState == overlongHeaderOnlyTrailingCR) &&
		!t.pendingBearerEligible() && !t.foldEligible()
}

func (t *overlongBearerTracker) advanceHeaderOnlyByte(buf string, idx int) {
	b := buf[idx]
	switch {
	case b == ':':
		if isHTTPAuthHeaderPrefixBeforeBearer(overlongBearerPrefixTail(t.hist, buf[:idx+1])) {
			t.headerOnlyState = overlongHeaderOnlyTrailingWS
		} else {
			t.headerOnlyState = overlongHeaderOnlyNone
		}
	case t.headerOnlyState == overlongHeaderOnlyTrailingWS && isHorizontalOrVerticalSpace(b):
		// Preserve header-only state across arbitrary trailing horizontal whitespace.
	case t.headerOnlyState == overlongHeaderOnlyTrailingWS && b == '\r':
		t.headerOnlyState = overlongHeaderOnlyTrailingCR
	default:
		t.headerOnlyState = overlongHeaderOnlyNone
	}
}

func (t *overlongBearerTracker) foldEligible() bool {
	return t.phase == overlongBearerToken && t.tokenBytes >= t.minFoldBytes
}

func (t *overlongBearerTracker) startFoldCompletedEligible() bool {
	return t.startFoldCompleted || (t.trackingStartFold && t.foldEligible())
}

func (t *overlongBearerTracker) activeShortStartFoldRemaining() (bool, uint8) {
	if !t.trackingStartFold || t.startFoldCompletedEligible() {
		return false, 0
	}
	switch t.phase {
	case overlongBearerToken:
		if t.tokenBytes > 0 && t.tokenBytes < t.minFoldBytes {
			return true, uint8(max(1, t.minFoldBytes-t.tokenBytes))
		}
	case overlongBearerIntroWord:
		if t.minFoldBytes > 0 {
			return true, uint8(t.minFoldBytes)
		}
	}
	return false, 0
}

func (t *overlongBearerTracker) activeTrailingShortBearerMin() (bool, uint8) {
	if t.trackingStartFold || t.minFoldBytes <= 0 {
		return false, 0
	}
	switch t.phase {
	case overlongBearerToken:
		if t.tokenBytes > 0 && t.tokenBytes < t.minFoldBytes {
			return true, uint8(t.minFoldBytes - t.tokenBytes)
		}
	case overlongBearerIntroWord:
		if t.minFoldBytes < 8 {
			return true, uint8(t.minFoldBytes)
		}
	}
	return false, 0
}

func (t *overlongBearerTracker) pendingBearerEligible() bool {
	if t.foldEligible() {
		return false
	}
	if t.phase == overlongBearerFoldGap {
		return t.foldGapPendingBearer
	}
	if !t.trackingStartFold && t.phase == overlongBearerSep && t.minFoldBytes == 8 {
		return t.sepAllowsPendingBearer
	}
	return t.phase == overlongBearerIntroWord && t.canStartPendingBearer
}

func (t *overlongBearerTracker) explicitPendingBearerEligible() bool {
	if t.foldEligible() {
		return false
	}
	if t.phase == overlongBearerFoldGap {
		return t.foldGapPendingBearer && t.foldGapPendingExplicit
	}
	if !t.trackingStartFold && t.phase == overlongBearerSep && t.minFoldBytes == 8 {
		return t.sepAllowsPendingBearer && t.sepExplicit
	}
	return t.phase == overlongBearerIntroWord && t.canStartPendingBearer && t.introExplicit
}

func overlongBearerPrefixTail(hist, prefix string) string {
	const maxPrefixBytes = 64
	if len(prefix) >= maxPrefixBytes {
		return prefix[len(prefix)-maxPrefixBytes:]
	}
	need := maxPrefixBytes - len(prefix)
	if len(hist) > need {
		hist = hist[len(hist)-need:]
	}
	return hist + prefix
}

func isHorizontalOrVerticalSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\f' || b == '\v'
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func matchBearerEscapedSepLen(s string, allowNewline bool) int {
	if len(s) < 2 || s[0] != '\\' {
		return 0
	}
	bs := 1
	for bs < len(s) && s[bs] == '\\' {
		bs++
	}
	if bs >= len(s) {
		return 0
	}
	esc := s[bs]
	if esc >= 'A' && esc <= 'Z' {
		esc += 'a' - 'A'
	}
	switch esc {
	case 't', 'f', 'v':
		return bs + 1
	case 'n', 'r':
		if allowNewline {
			return bs + 1
		}
		return 0
	case 'u':
		if bs+4 < len(s) && s[bs+1] == '0' && s[bs+2] == '0' && s[bs+3] == '0' {
			d := s[bs+4]
			if d >= 'A' && d <= 'Z' {
				d += 'a' - 'A'
			}
			switch d {
			case '9', 'b', 'c':
				return bs + 5
			case 'a', 'd':
				if allowNewline {
					return bs + 5
				}
			}
		}
	}
	return 0
}

func matchBearerFoldedNewlinePrefix(s string) int {
	switch {
	case strings.HasPrefix(s, "\r\n"):
		return 2
	case strings.HasPrefix(s, "\n"):
		return 1
	case strings.HasPrefix(s, `\\r\\n`):
		return 6
	case strings.HasPrefix(s, `\\n`):
		return 3
	case strings.HasPrefix(s, `\r\n`):
		return 4
	case strings.HasPrefix(s, `\n`):
		return 2
	case strings.HasPrefix(s, `\u000d\u000a`) || strings.HasPrefix(s, `\u000D\u000A`) ||
		strings.HasPrefix(s, `\u000d\u000A`) || strings.HasPrefix(s, `\u000D\u000a`):
		return 12
	case strings.HasPrefix(s, `\u000a`) || strings.HasPrefix(s, `\u000A`):
		return 6
	default:
		return 0
	}
}

func hasBearerFoldedGapPrefix(s string) bool {
	pos := matchBearerFoldedNewlinePrefix(s)
	if pos == 0 || pos >= len(s) {
		return false
	}
	return isHorizontalOrVerticalSpace(s[pos]) || matchBearerEscapedSepLen(s[pos:], false) > 0
}

func matchBearerIntroSepAt(s string) int {
	if len(s) == 0 {
		return 0
	}
	if isHorizontalOrVerticalSpace(s[0]) || s[0] == '\r' || s[0] == '\n' {
		return 1
	}
	if s[0] == '\\' {
		return matchBearerEscapedSepLen(s, true)
	}
	return 0
}

func (t *overlongBearerTracker) tryConsumeBearerIntro(buf string, i int, allowIntroWordAtEOF, allowFoldedGapIntro, atEOF, flushBeforePEM bool) (int, bool, bool) {
	if !t.canStartBearer || len(buf)-i < 6 || !strings.EqualFold(buf[i:i+6], "Bearer") {
		return i, false, false
	}
	explicit := (t.atIndentOnly && t.startPendingAuthHeaderOnly) ||
		t.headerOnlyState == overlongHeaderOnlyTrailingWS ||
		isHTTPAuthHeaderPrefixBeforeBearer(overlongBearerPrefixTail(t.hist, buf[:i]))
	if i+6 == len(buf) {
		if !atEOF || !allowIntroWordAtEOF {
			return i, false, false
		}
		if t.trackingStartFold || t.phase == overlongBearerSep || t.phase == overlongBearerToken {
			candBytes := min(8, t.tokenBytes+6)
			if candBytes >= t.minFoldBytes {
				return i, false, false
			}
			t.minFoldBytes -= candBytes
			t.tokenBytes = 0
		} else {
			t.minFoldBytes = 8
			t.tokenBytes = 0
			t.trackingStartFold = false
		}
		t.phase = overlongBearerIntroWord
		t.atIndentOnly = false
		t.headerOnlyState = overlongHeaderOnlyNone
		t.introExplicit = explicit
		t.sepExplicit = false
		t.foldGapPendingBearer = false
		t.foldGapPendingExplicit = false
		return i + 6, true, false
	}
	if !allowFoldedGapIntro {
		if nlLen := matchBearerFoldedNewlinePrefix(buf[i+6:]); nlLen > 0 {
			deferFoldedGap := false
			if !hasBearerFoldedGapPrefix(buf[i+6:]) && !atEOF && !flushBeforePEM {
				afterNL := buf[i+6+nlLen:]
				k := 0
				for k < len(afterNL) && afterNL[k] == '\\' {
					k++
				}
				if k > 0 && (k == len(afterNL) || len(afterNL)-k < 12) {
					deferFoldedGap = true
				}
			}
			if hasBearerFoldedGapPrefix(buf[i+6:]) || deferFoldedGap {
				candBytes := min(8, t.tokenBytes+6)
				t.phase = overlongBearerToken
				t.tokenBytes = candBytes
				t.atIndentOnly = false
				t.headerOnlyState = overlongHeaderOnlyNone
				t.sepExplicit = false
				t.foldGapPendingBearer = candBytes < t.minFoldBytes && t.canStartPendingBearer
				t.foldGapPendingExplicit = t.foldGapPendingBearer && explicit
				t.canStartBearer = false
				t.canStartPendingBearer = false
				return i + 6, true, false
			}
		}
		if t.phase == overlongBearerFoldGap || t.phase == overlongBearerToken {
			candBytes := min(8, t.tokenBytes+6)
			if candBytes >= t.minFoldBytes && isFoldContinuationBoundary(buf, i+6) {
				t.phase = overlongBearerToken
				t.tokenBytes = candBytes
				t.atIndentOnly = false
				t.headerOnlyState = overlongHeaderOnlyNone
				t.sepExplicit = false
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
				t.canStartBearer = false
				t.canStartPendingBearer = false
				return i + 6, true, false
			}
		}
	}
	if sepLen := matchBearerIntroSepAt(buf[i+6:]); sepLen > 0 {
		if t.trackingStartFold && min(8, t.tokenBytes+6) >= t.minFoldBytes && isFoldContinuationBoundary(buf, i+6) {
			t.startFoldCompleted = true
		}
		t.phase = overlongBearerSep
		t.tokenBytes = 0
		t.minFoldBytes = 8
		t.trackingStartFold = false
		t.atIndentOnly = false
		t.headerOnlyState = overlongHeaderOnlyNone
		t.introExplicit = false
		t.foldGapPendingBearer = false
		t.foldGapPendingExplicit = false
		t.sepAllowsPendingBearer = t.canStartPendingBearer
		t.sepExplicit = t.canStartPendingBearer && explicit
		t.canStartBearer = true
		t.canStartPendingBearer = true
		return i + 6 + sepLen, true, false
	}
	if buf[i+6] == '\\' && t.tryDeferBackslashRun(buf, i+6, overlongBSIntro, atEOF, flushBeforePEM) {
		t.introExplicit = explicit
		return len(buf), false, true
	}
	return i, false, false
}

func (t *overlongBearerTracker) feed(data []byte, atEOF bool) {
	t.feedWithLimit(data, atEOF, false)
}

func (t *overlongBearerTracker) feedBeforeMidLinePEM(data []byte) {
	t.feedWithLimit(data, false, true)
}

func (t *overlongBearerTracker) resetFromBackslashFail(phase overlongBackslashPhase) {
	t.phase = overlongBearerNone
	t.headerOnlyState = overlongHeaderOnlyNone
	t.atIndentOnly = false
	t.canStartBearer = true
	t.canStartPendingBearer = true
	t.foldGapPendingBearer = false
	t.foldGapPendingExplicit = false
	switch phase {
	case overlongBSSep:
		t.minFoldBytes = 8
		t.trackingStartFold = false
		t.introExplicit = false
		t.sepExplicit = false
	case overlongBSToken, overlongBSFoldGap, overlongBSIntro:
		t.tokenBytes = 0
		t.minFoldBytes = 8
		t.trackingStartFold = false
		t.introExplicit = false
		t.sepExplicit = false
	}
}

func (t *overlongBearerTracker) promoteFoldGapPendingToSep() {
	explicit := t.foldGapPendingExplicit
	t.phase = overlongBearerSep
	t.tokenBytes = 0
	t.minFoldBytes = 8
	t.trackingStartFold = false
	t.atIndentOnly = false
	t.headerOnlyState = overlongHeaderOnlyNone
	t.introExplicit = false
	t.foldGapPendingBearer = false
	t.foldGapPendingExplicit = false
	t.sepAllowsPendingBearer = true
	t.sepExplicit = explicit
	t.canStartBearer = true
	t.canStartPendingBearer = true
}

func (t *overlongBearerTracker) tryDeferBackslashRun(buf string, i int, phase overlongBackslashPhase, atEOF, flushBeforePEM bool) bool {
	if atEOF || flushBeforePEM || i >= len(buf) || buf[i] != '\\' {
		return false
	}
	j := i
	for j < len(buf) && buf[j] == '\\' {
		j++
	}
	if j < len(buf) && len(buf)-j >= 12 {
		return false
	}
	if i > 0 {
		t.hist = overlongBearerPrefixTail(t.hist, buf[:i])
	}
	t.hist = overlongBearerPrefixTail(t.hist, "\\")
	t.pendingBS = phase
	t.pendingBSCount = uint8(min(3, j-i))
	if j < len(buf) {
		t.carry = buf[j:]
	}
	return true
}

func (t *overlongBearerTracker) resolvePendingBackslash(buf string, atEOF, flushBeforePEM bool) (nextIdx int, stopped bool) {
	phase := t.pendingBS
	j := 0
	for j < len(buf) && buf[j] == '\\' {
		j++
	}
	totalBS := min(3, int(t.pendingBSCount)+j)
	if j == len(buf) || (!atEOF && !flushBeforePEM && len(buf)-j < 12) {
		if !atEOF && !flushBeforePEM {
			t.hist = overlongBearerPrefixTail(t.hist, "\\")
			t.pendingBSCount = uint8(totalBS)
			if j < len(buf) {
				t.carry = buf[j:]
			}
			return 0, true
		}
		t.pendingBS = overlongBSNone
		t.pendingBSCount = 0
		t.resetFromBackslashFail(phase)
		return len(buf), false
	}
	t.pendingBS = overlongBSNone
	t.pendingBSCount = 0
	var scratch [13]byte
	scratch[0] = '\\'
	n := copy(scratch[1:], buf[j:])
	tailSample := string(scratch[:1+n])
	escNonNL := matchBearerEscapedSepLen(tailSample, false)
	switch phase {
	case overlongBSLineStart:
		t.atLineStart = false
		switch {
		case t.startPendingBearerFold && escNonNL > 0:
			t.phase = overlongBearerSep
			t.minFoldBytes = max(1, int(t.startPendingBearerFoldMin))
			t.trackingStartFold = true
			t.sepAllowsPendingBearer = false
			t.sepExplicit = false
			return j + escNonNL - 1, false
		case t.startPendingBearer:
			if escAllowNL := matchBearerEscapedSepLen(tailSample, true); escAllowNL > 0 {
				t.phase = overlongBearerSep
				t.minFoldBytes = 8
				t.sepAllowsPendingBearer = true
				t.sepExplicit = t.startPendingExplicit
				t.headerOnlyState = overlongHeaderOnlyNone
				t.canStartBearer = true
				t.canStartPendingBearer = true
				return j + escAllowNL - 1, false
			}
		}
	case overlongBSSep:
		allowNL := !t.trackingStartFold && t.minFoldBytes == 8
		escLen := escNonNL
		if allowNL {
			escLen = matchBearerEscapedSepLen(tailSample, true)
		}
		if escLen > 0 {
			t.headerOnlyState = overlongHeaderOnlyNone
			t.canStartBearer = true
			t.canStartPendingBearer = true
			return j + escLen - 1, false
		}
	case overlongBSToken:
		if t.trackingStartFold && t.tokenBytes >= t.minFoldBytes && isFoldContinuationBoundary(tailSample, 0) {
			t.startFoldCompleted = true
		}
	case overlongBSFoldGap:
		if escNonNL > 0 {
			t.headerOnlyState = overlongHeaderOnlyNone
			t.canStartBearer = true
			t.canStartPendingBearer = true
			return j + escNonNL - 1, false
		}
		if t.foldGapPendingBearer {
			if escAllowNL := matchBearerEscapedSepLen(tailSample, true); escAllowNL > 0 {
				t.promoteFoldGapPendingToSep()
				return j + escAllowNL - 1, false
			}
		}
	case overlongBSIntro:
		if t.phase == overlongBearerFoldGap || t.phase == overlongBearerToken {
			candBytes := min(8, t.tokenBytes+6)
			if candBytes >= t.minFoldBytes && isFoldContinuationBoundary(tailSample, 0) {
				escAllowNL := matchBearerEscapedSepLen(tailSample, true)
				if totalBS <= 2 && escNonNL == 0 && escAllowNL > 0 {
					rest := buf[j+escAllowNL-1:]
					hasIndent := len(rest) > 0 && (isHorizontalOrVerticalSpace(rest[0]) || matchBearerEscapedSepLen(rest, false) > 0)
					pairNL := 0
					if !hasIndent && len(rest) > 0 && rest[0] == '\\' {
						isCR := len(tailSample) > 1 && (tailSample[1] == 'r' || tailSample[1] == 'R' ||
							strings.HasPrefix(tailSample[1:], "u000d") || strings.HasPrefix(tailSample[1:], "u000D"))
						if isCR && ((totalBS == 1 && (strings.HasPrefix(rest, `\n`) || strings.HasPrefix(rest, `\u000a`) || strings.HasPrefix(rest, `\u000A`))) ||
							(totalBS == 2 && strings.HasPrefix(rest, `\\n`))) && hasBearerFoldedGapPrefix(rest) {
							pairNL = matchBearerFoldedNewlinePrefix(rest)
						}
					}
					if hasIndent || pairNL > 0 {
						if t.trackingStartFold {
							t.startFoldCompleted = true
						}
						t.phase = overlongBearerFoldGap
						t.tokenBytes = candBytes
						t.headerOnlyState = overlongHeaderOnlyNone
						t.foldGapPendingBearer = false
						t.foldGapPendingExplicit = false
						t.canStartBearer = true
						t.canStartPendingBearer = true
						return j + escAllowNL - 1 + pairNL, false
					}
				}
				if t.trackingStartFold {
					t.startFoldCompleted = true
				}
				t.resetFromBackslashFail(phase)
				if escAllowNL > 0 {
					return j + escAllowNL - 1, false
				}
				return j, false
			}
		}
		if escAllowNL := matchBearerEscapedSepLen(tailSample, true); escAllowNL > 0 {
			if t.trackingStartFold && min(8, t.tokenBytes+6) >= t.minFoldBytes && isFoldContinuationBoundary(tailSample, 0) {
				t.startFoldCompleted = true
			}
			explicit := t.introExplicit
			t.phase = overlongBearerSep
			t.tokenBytes = 0
			t.minFoldBytes = 8
			t.trackingStartFold = false
			t.atIndentOnly = false
			t.headerOnlyState = overlongHeaderOnlyNone
			t.introExplicit = false
			t.foldGapPendingBearer = false
			t.foldGapPendingExplicit = false
			t.sepAllowsPendingBearer = t.canStartPendingBearer
			t.sepExplicit = t.canStartPendingBearer && explicit
			t.canStartBearer = true
			t.canStartPendingBearer = true
			return j + escAllowNL - 1, false
		}
		if t.phase != overlongBearerNone && t.trackingStartFold && min(8, t.tokenBytes+6) >= t.minFoldBytes && isFoldContinuationBoundary(tailSample, 0) {
			t.startFoldCompleted = true
		}
	}
	t.resetFromBackslashFail(phase)
	if escAllowNL := matchBearerEscapedSepLen(tailSample, true); escAllowNL > 0 {
		return j + escAllowNL - 1, false
	}
	return j, false
}

func (t *overlongBearerTracker) feedWithLimit(data []byte, atEOF, flushBeforePEM bool) {
	buf := t.carry + string(data)
	t.carry = ""
	if atEOF && len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
	}
	if !atEOF && !flushBeforePEM && len(buf) <= overlongCarryReserveBytes {
		t.carry = buf
		return
	}
	limit := len(buf)
	if !atEOF && !flushBeforePEM {
		limit = len(buf) - overlongCarryReserveBytes
		for limit > 0 && buf[limit] == '\\' && len(buf)-limit < 128 {
			limit--
		}
		if limit > 0 && buf[limit-1] == '\\' {
			for limit > 0 && buf[limit-1] == '\\' && len(buf)-limit < 128 {
				limit--
			}
		}
	}
	i := 0
	if t.pendingBS != overlongBSNone {
		var stopped bool
		i, stopped = t.resolvePendingBackslash(buf, atEOF, flushBeforePEM)
		if stopped {
			return
		}
	}
	if t.atLineStart && limit > 0 {
		t.atLineStart = false
		if buf[0] == '\\' && (t.startPendingBearerFold || t.startPendingBearer) &&
			t.tryDeferBackslashRun(buf, 0, overlongBSLineStart, atEOF, flushBeforePEM) {
			return
		}
		switch {
		case t.startPendingBearerFold && (isHorizontalOrVerticalSpace(buf[0]) || matchBearerEscapedSepLen(buf, false) > 0):
			t.phase = overlongBearerSep
			t.minFoldBytes = max(1, int(t.startPendingBearerFoldMin))
			t.trackingStartFold = true
			t.sepAllowsPendingBearer = false
			t.sepExplicit = false
		case t.startPendingBearer:
			t.phase = overlongBearerSep
			t.minFoldBytes = 8
			t.sepAllowsPendingBearer = true
			t.sepExplicit = t.startPendingExplicit
		}
	}
	for i < limit {
		if i+16 <= limit {
			c := buf[i]
			if c != '\\' && buf[i+1] == c && buf[i+15] == c {
				if run := repeatedStringByteRunLen(buf[i:limit]); run > 16 {
					// Every phase reaches its steady state within <= 9 identical bytes of c.
					i += run - 10
				}
			}
		}
		switch t.phase {
		case overlongBearerNone:
			if buf[i] == 'b' || buf[i] == 'B' {
				if nextIdx, ok, deferred := t.tryConsumeBearerIntro(buf, i, true, true, atEOF, flushBeforePEM); deferred {
					return
				} else if ok {
					i = nextIdx
					continue
				}
			}
			if buf[i] == '\\' {
				t.atIndentOnly = false
				t.headerOnlyState = overlongHeaderOnlyNone
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					t.canStartBearer = true
					t.canStartPendingBearer = true
					i += escLen
					continue
				}
				t.canStartBearer = true
				t.canStartPendingBearer = true
				for i < limit && buf[i] == '\\' {
					i++
				}
				continue
			}
			c := buf[i]
			if !isHorizontalOrVerticalSpace(c) {
				t.atIndentOnly = false
			}
			t.advanceHeaderOnlyByte(buf, i)
			t.canStartBearer = !isASCIIWordByte(c)
			t.canStartPendingBearer = !isBearerTokenByte(c) || c == '='
			i++
		case overlongBearerIntroWord:
			if sepLen := matchBearerIntroSepAt(buf[i:]); sepLen > 0 {
				t.phase = overlongBearerSep
				t.tokenBytes = 0
				t.minFoldBytes = 8
				t.trackingStartFold = false
				t.headerOnlyState = overlongHeaderOnlyNone
				t.sepAllowsPendingBearer = t.canStartPendingBearer
				t.sepExplicit = t.canStartPendingBearer && t.introExplicit
				t.introExplicit = false
				t.canStartBearer = true
				t.canStartPendingBearer = true
				i += sepLen
				continue
			}
			t.phase = overlongBearerNone
			t.minFoldBytes = 8
			t.trackingStartFold = false
			t.introExplicit = false
			t.sepExplicit = false
		case overlongBearerSep:
			if isHorizontalOrVerticalSpace(buf[i]) || (!t.trackingStartFold && t.minFoldBytes == 8 && buf[i] == '\r') {
				t.advanceHeaderOnlyByte(buf, i)
				t.canStartBearer = true
				t.canStartPendingBearer = true
				i++
				continue
			}
			if buf[i] == '\\' {
				if escLen := matchBearerEscapedSepLen(buf[i:], !t.trackingStartFold && t.minFoldBytes == 8); escLen > 0 {
					t.headerOnlyState = overlongHeaderOnlyNone
					t.canStartBearer = true
					t.canStartPendingBearer = true
					i += escLen
					continue
				}
				if t.tryDeferBackslashRun(buf, i, overlongBSSep, atEOF, flushBeforePEM) {
					return
				}
			}
			if buf[i] == 'b' || buf[i] == 'B' {
				if nextIdx, ok, deferred := t.tryConsumeBearerIntro(buf, i, true, false, atEOF, flushBeforePEM); deferred {
					return
				} else if ok {
					i = nextIdx
					continue
				}
			}
			if isBearerTokenByte(buf[i]) {
				t.advanceHeaderOnlyByte(buf, i)
				t.phase = overlongBearerToken
				t.tokenBytes = 1
				t.sepExplicit = false
				t.canStartBearer = !isASCIIWordByte(buf[i])
				t.canStartPendingBearer = buf[i] == '='
				i++
				continue
			}
			if buf[i] == '\\' {
				t.resetFromBackslashFail(overlongBSSep)
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					i += escLen
					continue
				}
			} else {
				t.phase = overlongBearerNone
				t.minFoldBytes = 8
				t.trackingStartFold = false
				t.sepExplicit = false
			}
		case overlongBearerToken:
			if buf[i] == 'b' || buf[i] == 'B' {
				if nextIdx, ok, deferred := t.tryConsumeBearerIntro(buf, i, t.canStartPendingBearer, false, atEOF, flushBeforePEM); deferred {
					return
				} else if ok {
					i = nextIdx
					continue
				}
			}
			if isBearerTokenByte(buf[i]) {
				t.advanceHeaderOnlyByte(buf, i)
				if t.tokenBytes < 8 {
					t.tokenBytes++
				}
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
				t.canStartBearer = !isASCIIWordByte(buf[i])
				t.canStartPendingBearer = buf[i] == '='
				i++
				continue
			}
			if buf[i] == '\\' {
				if nlLen := matchBearerFoldedNewlinePrefix(buf[i:]); nlLen > 0 {
					gapReady := hasBearerFoldedGapPrefix(buf[i:])
					deferGap := !gapReady && t.tryDeferBackslashRun(buf, i+nlLen, overlongBSFoldGap, atEOF, flushBeforePEM)
					if gapReady || deferGap {
						// Every matchBearerFoldedNewlinePrefix arm already satisfies
						// isFoldContinuationBoundary(buf, i), so a completed start-fold
						// remains valid regardless of how a deferred trailing backslash gap resolves.
						if t.trackingStartFold && t.tokenBytes >= t.minFoldBytes {
							t.startFoldCompleted = true
						}
						t.headerOnlyState = overlongHeaderOnlyNone
						t.phase = overlongBearerFoldGap
						t.canStartBearer = true
						// Keep canStartPendingBearer=true so tryConsumeBearerIntro after
						// whitespace/escaped-space sets sepAllowsPendingBearer=true cleanly.
						t.canStartPendingBearer = true
						if deferGap {
							return
						}
						i += nlLen
						continue
					}
					if t.foldGapPendingBearer {
						t.promoteFoldGapPendingToSep()
						i += nlLen
						continue
					}
				} else if t.tryDeferBackslashRun(buf, i, overlongBSToken, atEOF, flushBeforePEM) {
					return
				}
			}
			if t.trackingStartFold && t.tokenBytes >= t.minFoldBytes && isFoldContinuationBoundary(buf, i) {
				t.startFoldCompleted = true
			}
			if buf[i] == '\\' {
				t.resetFromBackslashFail(overlongBSToken)
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					i += escLen
					continue
				}
			} else {
				t.phase = overlongBearerNone
				t.tokenBytes = 0
				t.minFoldBytes = 8
				t.trackingStartFold = false
				t.introExplicit = false
				t.sepExplicit = false
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
			}
		case overlongBearerFoldGap:
			if isHorizontalOrVerticalSpace(buf[i]) {
				t.advanceHeaderOnlyByte(buf, i)
				t.canStartBearer = true
				t.canStartPendingBearer = true
				i++
				continue
			}
			if buf[i] == '\\' {
				if escLen := matchBearerEscapedSepLen(buf[i:], false); escLen > 0 {
					t.headerOnlyState = overlongHeaderOnlyNone
					t.canStartBearer = true
					t.canStartPendingBearer = true
					i += escLen
					continue
				}
				if t.tryDeferBackslashRun(buf, i, overlongBSFoldGap, atEOF, flushBeforePEM) {
					return
				}
			}
			if t.foldGapPendingBearer {
				if buf[i] == '\r' {
					t.promoteFoldGapPendingToSep()
					i++
					continue
				}
				if buf[i] == '\\' {
					if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
						t.promoteFoldGapPendingToSep()
						i += escLen
						continue
					}
				}
			}
			// Keep allowIntroWordAtEOF=false so a bare "Bearer" after an outer folded
			// gap stays in outer tokenBytes instead of converting into an intro word.
			if buf[i] == 'b' || buf[i] == 'B' {
				if nextIdx, ok, deferred := t.tryConsumeBearerIntro(buf, i, false, false, atEOF, flushBeforePEM); deferred {
					return
				} else if ok {
					i = nextIdx
					continue
				}
			}
			if isBearerTokenByte(buf[i]) {
				t.advanceHeaderOnlyByte(buf, i)
				t.phase = overlongBearerToken
				if t.tokenBytes < 8 {
					t.tokenBytes++
				}
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
				t.canStartBearer = !isASCIIWordByte(buf[i])
				t.canStartPendingBearer = buf[i] == '='
				i++
				continue
			}
			if buf[i] == '\\' {
				t.resetFromBackslashFail(overlongBSFoldGap)
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					i += escLen
					continue
				}
			} else {
				t.phase = overlongBearerNone
				t.tokenBytes = 0
				t.minFoldBytes = 8
				t.trackingStartFold = false
				t.introExplicit = false
				t.sepExplicit = false
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
			}
		}
	}
	if i > 0 {
		t.hist = overlongBearerPrefixTail(t.hist, buf[:i])
	}
	if !atEOF && i < len(buf) {
		t.carry = buf[i:]
	}
}

type overlongSpacePhase uint8

const (
	overlongSpaceBase overlongSpacePhase = iota
	overlongSpaceBS
	overlongSpaceU0
	overlongSpaceU1
	overlongSpaceU2
	overlongSpaceU3
	overlongSpaceFail
)

type overlongSpaceOnlyTracker struct {
	phase                overlongSpacePhase
	bsClamped            uint8
	jsonEscFail          bool
	bracketState         uint8 // 0=before '[', 1=after '[' WS/escWS, 2=after '[' non-WS, 3=failed
	bracketEscBS         uint8
	bracketPrefixEscWS   bool
	bracketAfterEscWS    bool
	lastByteWasCR        bool
	bracketTailOverflow  bool
	bracketAfterBytesCap uint16
	bracketTailBytes     uint16
}

func (t *overlongSpaceOnlyTracker) markBracketNonWS(rem int) {
	if t.bracketTailOverflow || int(t.bracketTailBytes)+rem >= maxDroppedPEMTailBytes {
		t.bracketTailOverflow = true
		t.bracketState = 3
		return
	}
	t.bracketTailBytes += uint16(rem)
	t.bracketState = 2
}

func (t *overlongSpaceOnlyTracker) feed(data []byte) {
	if len(data) > 0 {
		t.lastByteWasCR = data[len(data)-1] == '\r'
	}
	if t.phase == overlongSpaceFail && t.bracketState >= 2 {
		if t.bracketState == 2 {
			t.markBracketNonWS(len(data))
		}
		return
	}
	for idx, b := range data {
		if t.phase == overlongSpaceFail {
			if t.bracketState != 1 {
				return
			}
			if int(t.bracketTailBytes) >= maxDroppedPEMTailBytes-1 {
				t.bracketTailOverflow = true
			} else {
				t.bracketTailBytes++
			}
			if t.bracketEscBS == 1 {
				t.bracketEscBS = 0
				if b == 'n' || b == 'r' || b == 't' {
					t.bracketAfterEscWS = true
					t.bracketAfterBytesCap = uint16(min(int(t.bracketAfterBytesCap)+2, maxJSONAuthArrayLookbackBytes))
					continue
				}
				t.markBracketNonWS(len(data) - idx - 1)
				return
			}
			if isHorizontalOrVerticalSpace(b) || b == '\r' || b == '\n' {
				t.bracketAfterBytesCap = uint16(min(int(t.bracketAfterBytesCap)+1, maxJSONAuthArrayLookbackBytes))
				continue
			}
			if b == '\\' {
				t.bracketEscBS = 1
				continue
			}
			t.markBracketNonWS(len(data) - idx - 1)
			return
		}
		switch t.phase {
		case overlongSpaceFail:
			return
		case overlongSpaceBase:
			if isHorizontalOrVerticalSpace(b) || b == '\r' || b == '\n' {
				continue
			}
			if b == '\\' {
				t.phase = overlongSpaceBS
				t.bsClamped = 1
				continue
			}
			if b == '[' && t.bracketState == 0 {
				t.bracketState = 1
				t.bracketEscBS = 0
				t.bracketAfterEscWS = t.bracketPrefixEscWS
				t.bracketAfterBytesCap = 0
				t.bracketTailBytes = 0
			} else {
				t.bracketState = 3
			}
			t.phase = overlongSpaceFail
			t.jsonEscFail = true
			if t.bracketState != 1 {
				return
			}
		case overlongSpaceBS:
			if b == '\\' {
				t.bsClamped = 2
				t.jsonEscFail = true
				t.bracketState = 3
				continue
			}
			low := b
			if low >= 'A' && low <= 'Z' {
				low += 'a' - 'A'
			}
			switch low {
			case 'n', 'r', 't':
				if t.bsClamped != 1 || b != low {
					t.jsonEscFail = true
					t.bracketState = 3
				} else if t.bracketState == 0 {
					t.bracketPrefixEscWS = true
				}
				t.phase = overlongSpaceBase
				t.bsClamped = 0
			case 'f', 'v':
				t.jsonEscFail = true
				t.bracketState = 3
				t.phase = overlongSpaceBase
				t.bsClamped = 0
			case 'u':
				t.jsonEscFail = true
				t.bracketState = 3
				t.phase = overlongSpaceU0
				t.bsClamped = 0
			default:
				t.bracketState = 3
				t.phase = overlongSpaceFail
				t.jsonEscFail = true
				return
			}
		case overlongSpaceU0:
			if b == '0' {
				t.phase = overlongSpaceU1
			} else {
				t.phase = overlongSpaceFail
				return
			}
		case overlongSpaceU1:
			if b == '0' {
				t.phase = overlongSpaceU2
			} else {
				t.phase = overlongSpaceFail
				return
			}
		case overlongSpaceU2:
			if b == '0' {
				t.phase = overlongSpaceU3
			} else {
				t.phase = overlongSpaceFail
				return
			}
		case overlongSpaceU3:
			low := b
			if low >= 'A' && low <= 'Z' {
				low += 'a' - 'A'
			}
			switch low {
			case '9', 'a', 'b', 'c', 'd':
				t.phase = overlongSpaceBase
			default:
				t.phase = overlongSpaceFail
				return
			}
		}
	}
}

func (t *overlongSpaceOnlyTracker) status() (bearerSepOnly, jsonEscWSOnly bool) {
	if t.phase != overlongSpaceBase {
		return false, false
	}
	return true, !t.jsonEscFail
}

func (t *overlongSpaceOnlyTracker) authArrayContinuation(tail string, sawPEM, entryAllowPlain bool, entryHeaderMode uint8) (pendingAuthArrayState, bool) {
	if !entryAllowPlain && entryHeaderMode == pendingAuthHeaderNone {
		return pendingAuthArrayState{}, false
	}
	switch t.bracketState {
	case 1:
		if sawPEM || t.bracketEscBS != 0 {
			return pendingAuthArrayState{}, false
		}
		afterEscWS := t.bracketPrefixEscWS || t.bracketAfterEscWS
		if entryHeaderMode == pendingAuthHeaderPlainQuotedOnly && afterEscWS {
			return pendingAuthArrayState{}, false
		}
		var openQuoteBS int32
		switch {
		case entryHeaderMode == pendingAuthHeaderEscapedOnly || afterEscWS:
			openQuoteBS = -2
		case entryHeaderMode == pendingAuthHeaderPlainQuotedOnly:
			openQuoteBS = 0
		default:
			openQuoteBS = -1
		}
		return pendingAuthArrayState{
			active:          true,
			distToLastDelim: 0,
			distToEOL:       uint16(min(int(t.bracketAfterBytesCap)+1, maxJSONAuthArrayLookbackBytes)),
			quoteBS:         openQuoteBS,
		}, true
	case 2:
		if t.bracketTailOverflow || int(t.bracketTailBytes) >= maxDroppedPEMTailBytes {
			return pendingAuthArrayState{}, false
		}
		rawLen := len(tail)
		if t.lastByteWasCR {
			rawLen++
		}
		if int(t.bracketTailBytes) >= rawLen {
			return pendingAuthArrayState{}, false
		}
		pos := rawLen - 1 - int(t.bracketTailBytes)
		if pos < 0 || pos >= len(tail) || tail[pos] != '[' {
			return pendingAuthArrayState{}, false
		}
		sub := tail[pos:]
		cleanSub := sub
		if sawPEM {
			pemSpans, stillInPEM := collectPEMLineSpans(sub)
			if stillInPEM {
				return pendingAuthArrayState{}, false
			}
			if len(pemSpans) > 0 {
				cleanSub = applyDiagRedactionSpans(sub, pemSpans)
			}
		}
		eolBytes := 1
		if t.lastByteWasCR {
			eolBytes = 2
		}
		if t.bracketPrefixEscWS {
			if entryHeaderMode == pendingAuthHeaderPlainQuotedOnly {
				return pendingAuthArrayState{}, false
			}
			entryAllowPlain = false
			entryHeaderMode = pendingAuthHeaderEscapedOnly
		}
		return detectContinuationAuthArrayFromPendingHeader(sub, cleanSub, eolBytes, entryAllowPlain, entryHeaderMode)
	}
	return pendingAuthArrayState{}, false
}

type diagPendingShortFoldLine struct {
	metaID int32
	token  string
}

type overlongLinePat struct {
	pat        string
	kmp        []int
	wantPrefix bool
	wantSuffix bool
}

type overlongMultilineSpec struct {
	lines      []string
	sanitLines []string
	linePatIDs []int
}

type overlongLineMatchResult struct {
	exactMask  []bool
	prefixMask []bool
	suffixMask []bool
}

type overlongLineMatcherState struct {
	hasPendingCR  bool
	prefixPos     []int
	sawExtraAfter []bool
	kmpPos        []int
}

type overlongPreSpecMatch struct {
	firstMetaID      int32
	canCapturePrefix bool
	hasSafePrefix    bool
	safeCleanPrefix  string
}

type overlongPreSpecTracker struct {
	valid  []bool
	active []overlongPreSpecMatch
}

const maxJSONAuthArrayLookbackBytes = 4096

const (
	pendingAuthHeaderNone uint8 = iota
	pendingAuthHeaderEscapedOnly
	pendingAuthHeaderQuotedOnly
	pendingAuthHeaderPlainQuotedOnly
)

type pendingAuthArrayState struct {
	distToLastDelim uint16
	distToEOL       uint16
	quoteBS         int32
	active          bool
	headerMode      uint8
}

type diagRawLineEntry struct {
	rawLine                    string
	rawWithNL                  string
	cleanLine                  string
	deferShortFoldTok          string
	collapsedAppliedSpans      []diagSpan
	quoteBarriersRel           []diagQuoteBarrier
	cleanStart                 int
	cleanEnd                   int
	resolvedShortFoldStart     int
	resolvedShortFoldEnd       int
	collapsedPrefixLen         int
	segID                      int
	metaID                     int32
	metaMinID                  int32
	metaMaxID                  int32
	pendExplicitAuthArray      pendingAuthArrayState
	pendFoldMin                uint8
	pendQuote                  diagOpenQuoteKind
	exitQuote                  diagOpenQuoteKind
	inPEM                      bool
	pendBearer                 bool
	pendFold                   bool
	continuedShortFold         bool
	pendExplicitBearer         bool
	pendExplicitAuthHeaderOnly bool
	pendLogfmt                 bool
	suppress                   bool
	trimmedTail                bool
	overlapPreserved           bool
	collapsedIntoNext          bool
	collapsedPrefixContrib     bool
	collapsedAppliedCross      bool
	quoteBarrierAfter          bool
	quoteBarrierKnown          bool
	quoteBarrierLogfmt         bool
	fromRetained               bool
	exitLogfmtKnown            bool
	exitLogfmt                 bool
}

type diagRetainedLineMeta struct {
	cleanStart         int32
	cleanEnd           int32
	minID              int32
	maxID              int32
	inPEM              bool
	pendQuote          diagOpenQuoteKind
	exitQuote          diagOpenQuoteKind
	collapsedPrefixLen int32
	exitLogfmtKnown    bool
	exitLogfmt         bool
}

type boundedDiagBuffer struct {
	mu                            sync.Mutex
	retained                      bytes.Buffer
	pending                       bytes.Buffer
	droppingLine                  bool
	droppingSawNonSpace           bool
	droppedLineSawPEM             bool
	droppedPEMTail                string
	droppedTail                   string
	inPEMKeyBlock                 bool
	pendingBearer                 bool
	pendingBearerFold             bool
	pendingBearerFoldMin          uint8
	pendingShortFold              []diagPendingShortFoldLine
	pendingQuotedSecret           diagOpenQuoteKind
	pendingLogfmtQuoted           bool
	pendingExplicitBearer         bool
	pendingExplicitAuthHeaderOnly bool
	pendingExplicitAuthArray      pendingAuthArrayState
	overlongTracker               overlongBearerTracker
	overlongSpaceTracker          overlongSpaceOnlyTracker
	overlongQuoteTracker          overlongQuotedSecretTracker
	overlongLineMatcher           overlongLineMatcherState
	omittedMarkers                []diagOmittedRange
	quoteBarriers                 []diagQuoteBarrier
	retainedMeta                  []diagRetainedLineMeta
	nextRetainedMetaID            int32
	rawLines                      []diagRawLineEntry
	rawLinesBacking               []diagRawLineEntry
	rawBytes                      int
	curSegID                      int
	truncated                     bool
	droppedOverlong               bool
	preparedSecrets               []string
	multilineSecrets              []string
	maxMultilineSecretLen         int
	multilineHasRedactedMarker    bool
	multilineHasOmittedMarker     bool
	multilineMatchesBlankLine     bool
	overlongLinePats              []overlongLinePat
	overlongMLSpecs               []overlongMultilineSpec
	overlongSegTrackers           []overlongPreSpecTracker
	evictMatchDirty               bool
	evictSafeBytes                int
	redactedExporterForms         []string
}

func extractSingleLinePreparedSecrets(prepared []string) []string {
	var single []string
	for _, p := range prepared {
		if !strings.ContainsRune(p, '\n') {
			single = append(single, p)
		}
	}
	return single
}

func buildOverlongSpecSanitLines(lines, singlePrepared, redactedExporterForms []string) []string {
	var sanit []string
	for idx, ln := range lines {
		if ln == "" || len(ln) > collectorMaxPendingDiagLineBytes {
			continue
		}
		clean, _, _ := sanitizePEMLineWithExporterID(ln, false, singlePrepared, redactedExporterForms)
		if clean == ln {
			continue
		}
		if sanit == nil {
			sanit = make([]string, len(lines))
		}
		sanit[idx] = clean
	}
	return sanit
}

func (b *boundedDiagBuffer) SetExporterIDRedaction(exporterID string) {
	forms := buildExporterIDRedactionForms(exporterID)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.redactedExporterForms = forms
	if len(b.overlongMLSpecs) > 0 {
		singlePrepared := extractSingleLinePreparedSecrets(b.preparedSecrets)
		for i := range b.overlongMLSpecs {
			b.overlongMLSpecs[i].sanitLines = buildOverlongSpecSanitLines(b.overlongMLSpecs[i].lines, singlePrepared, forms)
		}
	}
}

func buildStringKMPTable(pat string) []int {
	if len(pat) == 0 {
		return nil
	}
	lps := make([]int, len(pat))
	j := 0
	for i := 1; i < len(pat); i++ {
		for j > 0 && pat[i] != pat[j] {
			j = lps[j-1]
		}
		if pat[i] == pat[j] {
			j++
		}
		lps[i] = j
	}
	return lps
}

func (b *boundedDiagBuffer) SetCredentialRedactions(creds bigqueryexporter.CredentialsConfig, extraSecrets ...string) {
	prepared := collectCollectorCredentialSecrets(creds, extraSecrets...)
	singlePrepared := extractSingleLinePreparedSecrets(prepared)
	b.mu.Lock()
	expForms := slices.Clone(b.redactedExporterForms)
	b.mu.Unlock()

	var multiline []string
	maxMLLen := 0
	hasRedactedMarker := false
	hasOmittedMarker := false
	matchesBlankLine := false
	patIDByStr := make(map[string]int)
	var linePats []overlongLinePat
	needKMP := make(map[int]bool)
	var mlSpecs []overlongMultilineSpec

	for _, s := range prepared {
		if strings.ContainsRune(s, '\n') && !strings.Contains(s, "\r\n") {
			multiline = append(multiline, s)
			if len(s) > maxMLLen {
				maxMLLen = len(s)
			}
			if strings.Contains(s, "[REDACTED") || strings.Contains(s, interpolatedExporterPlaceholder) {
				hasRedactedMarker = true
			}
			if strings.Contains(s, "[overlong diagnostic line omitted]") {
				hasOmittedMarker = true
			}
			lastNL := strings.LastIndexByte(s, '\n')
			if s[lastNL+1:] == "" {
				prevNL := strings.LastIndexByte(s[:lastNL], '\n')
				if s[prevNL+1:lastNL] == "" {
					matchesBlankLine = true
				}
			}
			lines := strings.Split(s, "\n")
			if len(lines) >= 2 {
				patIDs := make([]int, len(lines))
				for idx, ln := range lines {
					isOverlongLine := len(ln) > collectorMaxPendingDiagLineBytes
					isEdge := ln != "" && (idx == 0 || idx == len(lines)-1)
					if isOverlongLine || isEdge {
						id, ok := patIDByStr[ln]
						if !ok {
							id = len(linePats)
							patIDByStr[ln] = id
							linePats = append(linePats, overlongLinePat{pat: ln})
						}
						if isOverlongLine || idx == len(lines)-1 {
							linePats[id].wantPrefix = true
						}
						if isOverlongLine || idx == 0 {
							linePats[id].wantSuffix = true
							if len(ln) > maxDroppedPEMTailBytes {
								needKMP[id] = true
							}
						}
						patIDs[idx] = id
					} else {
						patIDs[idx] = -1
					}
				}
				mlSpecs = append(mlSpecs, overlongMultilineSpec{
					lines:      lines,
					sanitLines: buildOverlongSpecSanitLines(lines, singlePrepared, expForms),
					linePatIDs: patIDs,
				})
			}
		}
	}
	for id := range needKMP {
		linePats[id].kmp = buildStringKMPTable(linePats[id].pat)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !slices.Equal(b.redactedExporterForms, expForms) {
		for i := range mlSpecs {
			mlSpecs[i].sanitLines = buildOverlongSpecSanitLines(mlSpecs[i].lines, singlePrepared, b.redactedExporterForms)
		}
	}
	b.preparedSecrets = prepared
	b.multilineSecrets = multiline
	b.maxMultilineSecretLen = maxMLLen
	b.multilineHasRedactedMarker = hasRedactedMarker
	b.multilineHasOmittedMarker = hasOmittedMarker
	b.multilineMatchesBlankLine = matchesBlankLine
	b.overlongLinePats = linePats
	b.overlongMLSpecs = mlSpecs
	for i := range b.omittedMarkers {
		b.omittedMarkers[i].omittedCross = nil
		b.omittedMarkers[i].preMatched = nil
	}
	b.seedOverlongSegTrackersLocked()
	b.evictMatchDirty = len(multiline) > 0 && len(b.rawLines) > 0
	b.evictSafeBytes = 0
}

func (b *boundedDiagBuffer) canLineCompleteMultilineSecretLocked(rawLine string) bool {
	if len(b.multilineSecrets) == 0 {
		return false
	}
	if b.multilineHasRedactedMarker || b.multilineHasOmittedMarker || b.multilineMatchesBlankLine {
		return true
	}
	if len(b.overlongMLSpecs) != len(b.overlongSegTrackers) {
		return true
	}
	for sIdx, spec := range b.overlongMLSpecs {
		tr := &b.overlongSegTrackers[sIdx]
		L := len(spec.lines)
		if L < 2 || len(tr.valid) != L {
			return true
		}
		last := spec.lines[L-1]
		if last != "" {
			if tr.valid[L-1] && strings.HasPrefix(rawLine, last) {
				return true
			}
			continue
		}
		if L == 2 {
			if strings.HasSuffix(rawLine, spec.lines[0]) {
				return true
			}
		} else if tr.valid[L-2] && rawLine == spec.lines[L-2] {
			return true
		}
	}
	return false
}

func (b *boundedDiagBuffer) markTruncatedLocked() {
	b.truncated = true
	b.pending.Reset()
	b.pendingBearer = false
	b.pendingBearerFold = false
	b.pendingBearerFoldMin = 0
	b.pendingShortFold = nil
	b.pendingExplicitBearer = false
	b.pendingExplicitAuthHeaderOnly = false
	b.pendingExplicitAuthArray = pendingAuthArrayState{}
	b.pendingLogfmtQuoted = false
	b.overlongTracker = overlongBearerTracker{}
	b.overlongSpaceTracker = overlongSpaceOnlyTracker{}
	b.overlongQuoteTracker = overlongQuotedSecretTracker{}
	b.overlongSegTrackers = nil
}

func (b *boundedDiagBuffer) appendRetainedLineLocked(cleanLine string) bool {
	if b.truncated {
		return false
	}
	if b.retained.Len()+len(cleanLine)+1 > collectorMaxDiagBytes {
		b.markTruncatedLocked()
		b.truncateRetainedOverflowLocked()
		return false
	}
	b.retained.WriteString(cleanLine)
	b.retained.WriteByte('\n')
	return true
}

func (b *boundedDiagBuffer) appendRawLineLocked(ent diagRawLineEntry) {
	if len(b.rawLines) < cap(b.rawLines) {
		b.rawLines = append(b.rawLines, ent)
		return
	}
	if cap(b.rawLines) > 0 && cap(b.rawLinesBacking) > len(b.rawLines) {
		headOffset := cap(b.rawLinesBacking) - cap(b.rawLines)
		if headOffset > 0 && headOffset <= len(b.rawLinesBacking) {
			n := len(b.rawLines)
			copy(b.rawLinesBacking, b.rawLines)
			clear(b.rawLinesBacking[n:])
			b.rawLines = b.rawLinesBacking[:n]
			b.rawLines = append(b.rawLines, ent)
			return
		}
	}
	b.rawLines = append(b.rawLines, ent)
	b.rawLinesBacking = b.rawLines[:cap(b.rawLines)]
}

func computeFirstLineSafePrefix(
	rawLine string,
	inPEM, pendBearer, pendFold bool,
	pendQuote diagOpenQuoteKind,
	pendLogfmt bool,
	spec0 string,
	preparedSecrets, redactedExporterForms []string,
) (bool, string) {
	if spec0 == "" || len(rawLine) < len(spec0) || !strings.HasSuffix(rawLine, spec0) {
		return false, ""
	}
	rawPrefix := rawLine[:len(rawLine)-len(spec0)]
	if rawPrefix == "" {
		return true, ""
	}
	cleanPrefix, _, _, _, _, _ := sanitizePEMLineWithLogfmtPendingStateAndExtraCredSpans(
		rawPrefix, inPEM, pendBearer, pendFold, pendQuote,
		pendLogfmt || pendQuote == diagOpenQuoteEscapedLogfmt,
		preparedSecrets, redactedExporterForms, nil,
	)
	return true, cleanPrefix
}

func (b *boundedDiagBuffer) resetOverlongSegTrackersLocked() {
	if b.truncated || len(b.overlongMLSpecs) == 0 {
		b.overlongSegTrackers = nil
		return
	}
	if len(b.overlongSegTrackers) != len(b.overlongMLSpecs) {
		b.overlongSegTrackers = make([]overlongPreSpecTracker, len(b.overlongMLSpecs))
	}
	for i, spec := range b.overlongMLSpecs {
		needLen := len(spec.lines)
		if cap(b.overlongSegTrackers[i].valid) < needLen {
			b.overlongSegTrackers[i].valid = make([]bool, needLen)
			b.overlongSegTrackers[i].active = make([]overlongPreSpecMatch, needLen)
		} else {
			b.overlongSegTrackers[i].valid = b.overlongSegTrackers[i].valid[:needLen]
			b.overlongSegTrackers[i].active = b.overlongSegTrackers[i].active[:needLen]
			clear(b.overlongSegTrackers[i].valid)
			clear(b.overlongSegTrackers[i].active)
		}
	}
}

func (b *boundedDiagBuffer) advanceOverlongSegTrackersLocked(rawLine string, metaID int32, canCapturePrefix bool) {
	if b.truncated || len(b.overlongMLSpecs) == 0 {
		return
	}
	if len(b.overlongSegTrackers) != len(b.overlongMLSpecs) {
		b.resetOverlongSegTrackersLocked()
	}
	for sIdx, spec := range b.overlongMLSpecs {
		tr := &b.overlongSegTrackers[sIdx]
		L := len(spec.lines)
		if len(tr.valid) != L {
			continue
		}
		for k := L - 1; k >= 2; k-- {
			if tr.valid[k-1] && rawLine == spec.lines[k-1] {
				tr.valid[k] = true
				tr.active[k] = tr.active[k-1]
			} else {
				tr.valid[k] = false
				tr.active[k] = overlongPreSpecMatch{}
			}
		}
		if strings.HasSuffix(rawLine, spec.lines[0]) {
			tr.valid[1] = true
			tr.active[1] = overlongPreSpecMatch{
				firstMetaID:      metaID,
				canCapturePrefix: canCapturePrefix && spec.lines[0] != "",
			}
		} else {
			tr.valid[1] = false
			tr.active[1] = overlongPreSpecMatch{}
		}
	}
}

func (b *boundedDiagBuffer) captureSafePrefixesBeforeRawDropLocked(entries []diagRawLineEntry) {
	if len(b.overlongSegTrackers) == 0 || len(entries) == 0 {
		return
	}
	for _, ent := range entries {
		if ent.segID != b.curSegID || ent.trimmedTail || ent.suppress || ent.overlapPreserved || ent.collapsedIntoNext || ent.metaID == 0 {
			continue
		}
		for sIdx, spec := range b.overlongMLSpecs {
			if sIdx >= len(b.overlongSegTrackers) {
				break
			}
			tr := &b.overlongSegTrackers[sIdx]
			for k := 1; k < len(tr.valid); k++ {
				if tr.valid[k] && tr.active[k].firstMetaID == ent.metaID && tr.active[k].canCapturePrefix && !tr.active[k].hasSafePrefix {
					hasSafe, safePrefix := computeFirstLineSafePrefix(
						ent.rawLine, ent.inPEM, ent.pendBearer, ent.pendFold, ent.pendQuote, ent.pendLogfmt,
						spec.lines[0], b.preparedSecrets, b.redactedExporterForms,
					)
					tr.active[k].hasSafePrefix = hasSafe
					tr.active[k].safeCleanPrefix = safePrefix
				}
			}
		}
	}
}

func (b *boundedDiagBuffer) seedOverlongSegTrackersLocked() {
	b.resetOverlongSegTrackersLocked()
	if b.truncated || len(b.overlongMLSpecs) == 0 {
		return
	}
	segStart := 0
	if b.curSegID > 0 && b.curSegID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[b.curSegID-1].end
	}
	curStart := len(b.rawLines)
	for curStart > 0 && b.rawLines[curStart-1].segID == b.curSegID {
		curStart--
	}
	firstRawStart := b.retained.Len()
	if curStart < len(b.rawLines) && b.rawLines[curStart].cleanStart >= segStart && b.rawLines[curStart].cleanStart <= firstRawStart {
		firstRawStart = b.rawLines[curStart].cleanStart
	}
	if firstRawStart > segStart {
		retainedStr := b.retained.String()
		for _, m := range b.retainedMeta {
			sOff := int(m.cleanStart)
			eOff := int(m.cleanEnd)
			if sOff < segStart {
				continue
			}
			if sOff >= firstRawStart {
				break
			}
			eOff = min(eOff, firstRawStart)
			line := strings.TrimSuffix(retainedStr[sOff:eOff], "\n")
			b.advanceOverlongSegTrackersLocked(line, m.minID, false)
		}
	}
	for i := curStart; i < len(b.rawLines); i++ {
		ent := b.rawLines[i]
		b.advanceOverlongSegTrackersLocked(ent.rawLine, ent.metaID, !ent.trimmedTail && !ent.suppress)
	}
}

func diagResultMatchesAt(cross []overlongLineMatchResult, kFirst, specLen, patID int) bool {
	if patID < 0 {
		return false
	}
	for _, res := range cross {
		switch kFirst {
		case 0:
			if patID < len(res.suffixMask) && res.suffixMask[patID] {
				return true
			}
		case specLen - 1:
			if patID < len(res.prefixMask) && res.prefixMask[patID] {
				return true
			}
		default:
			if patID < len(res.exactMask) && res.exactMask[patID] {
				return true
			}
		}
	}
	return false
}

func computePreMatchedOverlongSpecs(
	rawLines []diagRawLineEntry,
	curSegID int,
	specs []overlongMultilineSpec,
	trackers []overlongPreSpecTracker,
	cross []overlongLineMatchResult,
	preparedSecrets, redactedExporterForms []string,
) [][]diagPreMatchedEntry {
	if len(specs) == 0 || len(cross) == 0 {
		return nil
	}
	curStart := len(rawLines)
	for curStart > 0 && rawLines[curStart-1].segID == curSegID {
		curStart--
	}
	segRaw := rawLines[curStart:]
	var out [][]diagPreMatchedEntry
	for specIdx, spec := range specs {
		L := len(spec.lines)
		var tr *overlongPreSpecTracker
		if specIdx < len(trackers) {
			tr = &trackers[specIdx]
		}
		for kFirst := 1; kFirst < L; kFirst++ {
			if !diagResultMatchesAt(cross, kFirst, L, spec.linePatIDs[kFirst]) {
				continue
			}
			if tr == nil || kFirst >= len(tr.valid) || !tr.valid[kFirst] {
				continue
			}
			act := tr.active[kFirst]
			hasSafe := act.hasSafePrefix
			safePrefix := act.safeCleanPrefix
			if !hasSafe && act.canCapturePrefix && kFirst <= len(segRaw) {
				ent := segRaw[len(segRaw)-kFirst]
				if !ent.trimmedTail && !ent.suppress && !ent.overlapPreserved && !ent.collapsedIntoNext && ent.metaID == act.firstMetaID {
					hasSafe, safePrefix = computeFirstLineSafePrefix(
						ent.rawLine, ent.inPEM, ent.pendBearer, ent.pendFold, ent.pendQuote, ent.pendLogfmt,
						spec.lines[0], preparedSecrets, redactedExporterForms,
					)
				}
			}
			if out == nil {
				out = make([][]diagPreMatchedEntry, len(specs))
			}
			if out[specIdx] == nil {
				out[specIdx] = make([]diagPreMatchedEntry, L)
			}
			out[specIdx][kFirst] = diagPreMatchedEntry{
				matched:         true,
				firstMetaID:     act.firstMetaID,
				hasSafePrefix:   hasSafe,
				safeCleanPrefix: safePrefix,
			}
		}
	}
	return out
}

func (b *boundedDiagBuffer) appendOmittedMarkerLineLocked(marker string, cross []overlongLineMatchResult) {
	preMatched := computePreMatchedOverlongSpecs(
		b.rawLines, b.curSegID, b.overlongMLSpecs, b.overlongSegTrackers, cross,
		b.preparedSecrets, b.redactedExporterForms,
	)
	b.resetOverlongSegTrackersLocked()
	start := b.retained.Len()
	if b.appendRetainedLineLocked(marker) {
		b.omittedMarkers = append(b.omittedMarkers, diagOmittedRange{
			start:        start,
			end:          b.retained.Len(),
			exitQuote:    b.pendingQuotedSecret,
			exitLogfmt:   b.pendingLogfmtQuoted,
			omittedCross: cross,
			preMatched:   preMatched,
		})
		b.curSegID++
	}
}

func (b *boundedDiagBuffer) resetOverlongLineMatcherLocked() {
	if len(b.overlongLinePats) == 0 {
		b.overlongLineMatcher = overlongLineMatcherState{}
		return
	}
	n := len(b.overlongLinePats)
	prefixPos := make([]int, n)
	for idx, patInfo := range b.overlongLinePats {
		if !patInfo.wantPrefix {
			prefixPos[idx] = -1
		}
	}
	b.overlongLineMatcher = overlongLineMatcherState{
		prefixPos:     prefixPos,
		sawExtraAfter: make([]bool, n),
		kmpPos:        make([]int, n),
	}
}

func (b *boundedDiagBuffer) feedOverlongLineMatcherLocked(data []byte, atEOF bool) {
	if len(b.overlongLinePats) == 0 {
		return
	}
	st := &b.overlongLineMatcher
	if len(st.prefixPos) != len(b.overlongLinePats) {
		b.resetOverlongLineMatcherLocked()
		st = &b.overlongLineMatcher
	}
	feedChunk := func(chunk []byte) {
		for idx, patInfo := range b.overlongLinePats {
			pat := patInfo.pat
			pos := st.prefixPos[idx]
			if pos >= 0 && !st.sawExtraAfter[idx] {
				remPat := pat[pos:]
				switch {
				case len(remPat) == 0:
					if len(chunk) > 0 {
						st.sawExtraAfter[idx] = true
					}
				case len(chunk) <= len(remPat):
					if string(chunk) == remPat[:len(chunk)] {
						st.prefixPos[idx] = pos + len(chunk)
					} else {
						st.prefixPos[idx] = -1
					}
				case string(chunk[:len(remPat)]) == remPat:
					st.prefixPos[idx] = len(pat)
					st.sawExtraAfter[idx] = true
				default:
					st.prefixPos[idx] = -1
				}
			}
			if patInfo.kmp != nil {
				j := st.kmpPos[idx]
				for _, ch := range chunk {
					if j == len(pat) {
						j = patInfo.kmp[j-1]
					}
					for j > 0 && ch != pat[j] {
						j = patInfo.kmp[j-1]
					}
					if ch == pat[j] {
						j++
					}
				}
				st.kmpPos[idx] = j
			}
		}
	}
	if st.hasPendingCR && len(data) > 0 {
		st.hasPendingCR = false
		feedChunk([]byte{'\r'})
	}
	if !atEOF && len(data) > 0 && data[len(data)-1] == '\r' {
		st.hasPendingCR = true
		data = data[:len(data)-1]
	} else if atEOF && len(data) > 0 && data[len(data)-1] == '\r' {
		data = data[:len(data)-1]
	}
	if len(data) > 0 {
		feedChunk(data)
	}
}

func (b *boundedDiagBuffer) finishOverlongLineMatcherLocked(tailStr string) []overlongLineMatchResult {
	if len(b.overlongLinePats) == 0 {
		return nil
	}
	n := len(b.overlongLinePats)
	res := overlongLineMatchResult{
		exactMask:  make([]bool, n),
		prefixMask: make([]bool, n),
		suffixMask: make([]bool, n),
	}
	anyHit := false
	st := &b.overlongLineMatcher
	for idx, patInfo := range b.overlongLinePats {
		exactHit := false
		if patInfo.wantPrefix && idx < len(st.prefixPos) && st.prefixPos[idx] == len(patInfo.pat) {
			res.prefixMask[idx] = true
			anyHit = true
			if !st.sawExtraAfter[idx] {
				res.exactMask[idx] = true
				exactHit = true
			}
		}
		if patInfo.wantSuffix {
			switch {
			case exactHit:
				res.suffixMask[idx] = true
				anyHit = true
			case patInfo.kmp != nil:
				if idx < len(st.kmpPos) && st.kmpPos[idx] == len(patInfo.pat) {
					res.suffixMask[idx] = true
					anyHit = true
				}
			case len(patInfo.pat) <= len(tailStr) && strings.HasSuffix(tailStr, patInfo.pat):
				res.suffixMask[idx] = true
				anyHit = true
			}
		}
	}
	b.overlongLineMatcher = overlongLineMatcherState{}
	if !anyHit {
		return nil
	}
	return []overlongLineMatchResult{res}
}

func (b *boundedDiagBuffer) initOverlongQuoteTrackerLocked(pendingBytes, chunk []byte) {
	b.overlongQuoteTracker = overlongQuotedSecretTracker{}
	startQuote := b.pendingQuotedSecret
	startLogfmt := b.pendingLogfmtQuoted || startQuote == diagOpenQuoteEscapedLogfmt
	if (startQuote != diagOpenQuoteNone || startLogfmt) && !b.inPEMKeyBlock {
		headLen := min(len(pendingBytes)+len(chunk), overlongFreshPrefixBytes)
		headBuf := make([]byte, 0, headLen)
		takePending := min(len(pendingBytes), headLen)
		headBuf = append(headBuf, pendingBytes[:takePending]...)
		if takeChunk := headLen - takePending; takeChunk > 0 {
			headBuf = append(headBuf, chunk[:takeChunk]...)
		}
		if isFreshOverlongDiagRecordPrefix(string(headBuf)) {
			startQuote = diagOpenQuoteNone
			startLogfmt = false
		}
	}
	b.overlongQuoteTracker.resetWithLogfmt(startQuote, startLogfmt)
}

func appendRollingDiagTail(prev string, data []byte, maxBytes int) string {
	if len(data) >= maxBytes {
		return string(data[len(data)-maxBytes:])
	}
	if len(prev)+len(data) <= maxBytes {
		return prev + string(data)
	}
	keepPrev := maxBytes - len(data)
	return prev[len(prev)-keepPrev:] + string(data)
}

func containsNonSpaceDiagByte(data []byte) bool {
	for _, c := range data {
		if !isHorizontalOrVerticalSpace(c) && c != '\r' {
			return true
		}
	}
	return false
}

func updatePEMStateForDroppedBytes(curInBlock bool, priorTail string, data []byte) (nextInBlock bool, sawPEM bool, nextTail string) {
	scan := priorTail + string(data)
	pos := 0
	for pos < len(scan) {
		if curInBlock {
			endLoc := reDiagPEMEnd.FindStringIndex(scan[pos:])
			if endLoc == nil {
				break
			}
			pos += endLoc[1]
			curInBlock = false
			sawPEM = true
			continue
		}
		beginLoc := reDiagPEMBegin.FindStringIndex(scan[pos:])
		if beginLoc == nil {
			break
		}
		pos += beginLoc[1]
		curInBlock = true
		sawPEM = true
	}
	rem := scan[pos:]
	if len(rem) > maxDroppedPEMTailBytes {
		rem = rem[len(rem)-maxDroppedPEMTailBytes:]
	}
	return curInBlock, sawPEM, rem
}

func collectPEMLineSpans(line string) (spans []diagSpan, nextInBlock bool) {
	pos := 0
	for pos < len(line) {
		beginLoc := reDiagPEMBegin.FindStringIndex(line[pos:])
		if beginLoc == nil {
			break
		}
		beginIdx := pos + beginLoc[0]
		afterBegin := pos + beginLoc[1]
		endLoc := reDiagPEMEnd.FindStringIndex(line[afterBegin:])
		if endLoc == nil {
			spans = append(spans, diagSpan{start: beginIdx, end: len(line), kind: diagSpanPEM, repl: "[REDACTED_PRIVATE_KEY]"})
			return spans, true
		}
		endIdx := afterBegin + endLoc[1]
		spans = append(spans, diagSpan{start: beginIdx, end: endIdx, kind: diagSpanPEM, repl: "[REDACTED_PRIVATE_KEY]"})
		pos = endIdx
	}
	return spans, false
}

func sanitizePEMLineWithExporterID(
	line string,
	inBlock bool,
	secrets []string,
	redactedExporterForms []string,
) (clean string, nextInBlock bool, suppress bool) {
	clean, nextInBlock, _, _, suppress = sanitizePEMLineWithPendingState(line, inBlock, false, false, secrets, redactedExporterForms)
	return clean, nextInBlock, suppress
}

func (b *boundedDiagBuffer) feedDroppedTrackersLocked(data []byte, atEOF bool) (sawPEM bool) {
	b.feedOverlongLineMatcherLocked(data, atEOF)
	b.overlongSpaceTracker.feed(data)
	priorInBlock := b.inPEMKeyBlock
	priorPEMTail := b.droppedPEMTail
	nextInBlock, saw, nextPEMTail := updatePEMStateForDroppedBytes(priorInBlock, priorPEMTail, data)
	b.inPEMKeyBlock = nextInBlock
	b.droppedPEMTail = nextPEMTail
	if !priorInBlock && !saw {
		b.overlongQuoteTracker.feed(data)
		b.overlongTracker.feed(data, atEOF)
		return false
	}
	scan := priorPEMTail + string(data)
	pos := 0
	curIn := priorInBlock
	lastPost := 0
	didResetBearer := false
	for pos < len(scan) {
		if curIn {
			endLoc := reDiagPEMEnd.FindStringIndex(scan[pos:])
			if endLoc == nil {
				break
			}
			pos += endLoc[1]
			curIn = false
			b.overlongTracker.resetAfterMidLinePEM()
			didResetBearer = true
			lastPost = max(0, pos-len(priorPEMTail))
			continue
		}
		beginLoc := reDiagPEMBegin.FindStringIndex(scan[pos:])
		if beginLoc == nil {
			break
		}
		segEndInScan := pos + beginLoc[0]
		rawStart := max(0, pos-len(priorPEMTail))
		rawEnd := max(0, segEndInScan-len(priorPEMTail))
		if rawEnd > rawStart {
			b.overlongQuoteTracker.feed(data[rawStart:rawEnd])
			b.overlongTracker.feedBeforeMidLinePEM(data[rawStart:rawEnd])
		} else {
			b.overlongTracker.feedBeforeMidLinePEM(nil)
		}
		pos += beginLoc[1]
		curIn = true
		b.overlongQuoteTracker.invalidateLogfmt()
	}
	if !curIn {
		if !didResetBearer {
			b.overlongTracker.resetAfterMidLinePEM()
		}
		if lastPost < len(data) {
			b.overlongQuoteTracker.feed(data[lastPost:])
			b.overlongTracker.feed(data[lastPost:], atEOF)
		} else if atEOF {
			b.overlongTracker.feed(nil, true)
		}
	} else {
		b.overlongTracker.resetAfterMidLinePEM()
	}
	return saw
}

func (b *boundedDiagBuffer) finishOverlongLineLocked(omitLineStartedInBlock, nonSpace, sawPEM bool, tailStr string) {
	b.overlongQuoteTracker.finishLine()
	entryExplicitAuthHeaderOnly := b.pendingExplicitAuthHeaderOnly
	entryExplicitAuthArray := b.pendingExplicitAuthArray
	spaceTracker := b.overlongSpaceTracker
	bearerSepOnly, jsonEscWSOnly := spaceTracker.status()
	foldOK := b.overlongTracker.foldEligible()
	startFoldCompleted := b.overlongTracker.startFoldCompletedEligible()
	activeStartFold, startFoldRemMin := b.overlongTracker.activeShortStartFoldRemaining()
	trailingShortBearer, trailingShortBearerMin := b.overlongTracker.activeTrailingShortBearerMin()
	streamPendingOK := b.overlongTracker.pendingBearerEligible()
	explicitPendingOK := b.overlongTracker.explicitPendingBearerEligible()
	explicitAuthHeaderOnlyOK := b.overlongTracker.explicitAuthHeaderOnlyEligible()
	survivingQuote := b.overlongQuoteTracker.quote()
	closedByLogfmtTail := b.overlongQuoteTracker.closedByLogfmtTail
	overlongExitLogfmt := b.overlongQuoteTracker.exitLogfmtQuoted
	crossMatches := b.finishOverlongLineMatcherLocked(tailStr)
	b.droppingLine = false
	b.droppingSawNonSpace = false
	b.droppedLineSawPEM = false
	b.droppedPEMTail = ""
	b.droppedTail = ""
	b.overlongTracker = overlongBearerTracker{}
	b.overlongQuoteTracker = overlongQuotedSecretTracker{}
	b.overlongSpaceTracker = overlongSpaceOnlyTracker{}
	applyOverlongQuoteExit := func(nextQuote diagOpenQuoteKind) {
		switch {
		case survivingQuote != diagOpenQuoteNone:
			b.pendingQuotedSecret = survivingQuote
			b.pendingLogfmtQuoted = survivingQuote == diagOpenQuoteEscapedLogfmt || overlongExitLogfmt
		case closedByLogfmtTail:
			b.pendingQuotedSecret = diagOpenQuoteNone
			b.pendingLogfmtQuoted = false
		default:
			b.pendingQuotedSecret = nextQuote
			b.pendingLogfmtQuoted = overlongExitLogfmt || nextQuote == diagOpenQuoteEscapedLogfmt
		}
	}
	switch {
	case b.inPEMKeyBlock:
		if startFoldCompleted && len(b.pendingShortFold) > 0 {
			b.resolvePendingShortFoldLocked()
		} else {
			b.pendingShortFold = nil
		}
		b.pendingBearer = false
		b.pendingBearerFold = false
		b.pendingBearerFoldMin = 0
		b.pendingExplicitBearer = false
		b.pendingExplicitAuthHeaderOnly = false
		b.pendingExplicitAuthArray = pendingAuthArrayState{}
		b.pendingQuotedSecret = survivingQuote
		b.pendingLogfmtQuoted = false
	case !nonSpace && !sawPEM:
		// Overlong whitespace-only lines preserve pending Bearer and pending quoted-secret state,
		// while clearing an active token fold so it does not bridge across an omitted blank line.
		b.pendingBearerFold = false
		b.pendingBearerFoldMin = 0
		b.pendingShortFold = nil
		if b.pendingExplicitAuthArray.active {
			b.pendingExplicitAuthArray.distToEOL = maxJSONAuthArrayLookbackBytes
		}
	case !sawPEM && survivingQuote == diagOpenQuoteNone && !closedByLogfmtTail && (bearerSepOnly || jsonEscWSOnly):
		b.pendingBearerFold = false
		b.pendingBearerFoldMin = 0
		b.pendingShortFold = nil
		if b.pendingBearer && bearerSepOnly {
			b.pendingExplicitAuthHeaderOnly = false
			b.pendingExplicitAuthArray = pendingAuthArrayState{}
		} else {
			b.pendingBearer = false
			b.pendingExplicitBearer = false
			if jsonEscWSOnly {
				switch {
				case b.pendingExplicitAuthArray.active && b.pendingExplicitAuthArray.quoteBS != 0:
					if b.pendingExplicitAuthArray.quoteBS == -1 {
						b.pendingExplicitAuthArray.quoteBS = -2
					}
					b.pendingExplicitAuthArray.distToEOL = maxJSONAuthArrayLookbackBytes
				case b.pendingExplicitAuthHeaderOnly ||
					b.pendingExplicitAuthArray.headerMode == pendingAuthHeaderQuotedOnly ||
					b.pendingExplicitAuthArray.headerMode == pendingAuthHeaderEscapedOnly:
					b.pendingExplicitAuthHeaderOnly = false
					b.pendingExplicitAuthArray = pendingAuthArrayState{headerMode: pendingAuthHeaderEscapedOnly}
				default:
					b.pendingExplicitAuthHeaderOnly = false
					b.pendingExplicitAuthArray = pendingAuthArrayState{}
				}
			} else {
				b.pendingExplicitAuthHeaderOnly = false
				b.pendingExplicitAuthArray = pendingAuthArrayState{}
			}
		}
	case foldOK:
		if startFoldCompleted && len(b.pendingShortFold) > 0 {
			b.resolvePendingShortFoldLocked()
		} else {
			b.pendingShortFold = nil
		}
		b.pendingBearer = false
		b.pendingBearerFold = true
		b.pendingBearerFoldMin = 0
		b.pendingExplicitBearer = false
		b.pendingExplicitAuthHeaderOnly = false
		b.pendingExplicitAuthArray = pendingAuthArrayState{}
		nextQuote := diagOpenQuoteNone
		if survivingQuote == diagOpenQuoteNone && !closedByLogfmtTail {
			nonPEMTail := rawNonPEMTail(tailStr)
			_, _, _, _, _, _, _, _, nextQuote, _, _, _, _ = sanitizePEMLineWithExplicitFoldMinOpts(nonPEMTail, false, false, false, 0, false, false, pendingAuthArrayState{}, diagOpenQuoteNone, false, b.preparedSecrets, b.redactedExporterForms, nil, false, true, false, false)
		}
		applyOverlongQuoteExit(nextQuote)
	default:
		switch {
		case startFoldCompleted && len(b.pendingShortFold) > 0:
			b.resolvePendingShortFoldLocked()
		case activeStartFold && survivingQuote == diagOpenQuoteNone:
			// Preserve b.pendingShortFold across omitted short continuations (< minFoldBytes).
		default:
			b.pendingShortFold = nil
		}
		nonPEMTail := rawNonPEMTail(tailStr)
		_, _, nextPending, nextFold, nextFoldMin, _, _, _, nextQuote, _, _, _, _ := sanitizePEMLineWithExplicitFoldMinOpts(nonPEMTail, false, false, false, 0, false, false, pendingAuthArrayState{}, diagOpenQuoteNone, false, b.preparedSecrets, b.redactedExporterForms, nil, false, true, false, survivingQuote == diagOpenQuoteNone)
		if !streamPendingOK {
			nextPending = false
		} else if !nextPending && !nextFold && !strings.Contains(strings.ToLower(nonPEMTail), "bearer") {
			nextPending = true
		}
		switch {
		case activeStartFold && survivingQuote == diagOpenQuoteNone:
			nextFold = true
			nextFoldMin = startFoldRemMin
		case survivingQuote == diagOpenQuoteNone && trailingShortBearer:
			if !nextFold || trailingShortBearerMin < nextFoldMin {
				nextFoldMin = trailingShortBearerMin
			}
			nextFold = true
		default:
			nextFold = false
			nextFoldMin = 0
		}
		b.pendingBearer = nextPending
		b.pendingBearerFold = nextFold
		b.pendingBearerFoldMin = nextFoldMin
		b.pendingExplicitBearer = nextPending && (explicitPendingOK || isPendingExplicitBearerHeaderLine(nonPEMTail, nonPEMTail))
		if !nextPending && !nextFold && nextQuote == diagOpenQuoteNone {
			headerOnly, nextArr := detectPendingExplicitAuthHeaderAndArrayState(nonPEMTail, nonPEMTail, 1)
			if !explicitAuthHeaderOnlyOK && !headerOnly && !nextArr.active && nextArr.headerMode == pendingAuthHeaderNone {
				if contArr, ok := spaceTracker.authArrayContinuation(tailStr, sawPEM, entryExplicitAuthHeaderOnly, entryExplicitAuthArray.headerMode); ok {
					nextArr = contArr
				}
			}
			b.pendingExplicitAuthHeaderOnly = explicitAuthHeaderOnlyOK || headerOnly
			if !b.pendingExplicitAuthHeaderOnly {
				b.pendingExplicitAuthArray = nextArr
			} else {
				b.pendingExplicitAuthArray = pendingAuthArrayState{}
			}
		} else {
			b.pendingExplicitAuthHeaderOnly = false
			b.pendingExplicitAuthArray = pendingAuthArrayState{}
		}
		applyOverlongQuoteExit(nextQuote)
	}
	if b.retained.Len() > collectorMaxDiagBytes {
		b.truncateRetainedOverflowLocked()
	}
	switch {
	case sawPEM:
		b.appendOmittedMarkerLineLocked("[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]", crossMatches)
	case !omitLineStartedInBlock:
		b.appendOmittedMarkerLineLocked("[overlong diagnostic line omitted]", crossMatches)
	}
}

func (b *boundedDiagBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		return len(p), nil
	}
	const evictWriteBatchHysteresis = 4096
	rem := p
	for len(rem) > 0 && !b.truncated {
		if b.droppingLine {
			nl := bytes.IndexByte(rem, '\n')
			if nl < 0 {
				saw := b.feedDroppedTrackersLocked(rem, false)
				b.droppedTail = appendRollingDiagTail(b.droppedTail, rem, maxDroppedPEMTailBytes)
				b.droppedLineSawPEM = b.droppedLineSawPEM || saw
				if !b.droppingSawNonSpace {
					b.droppingSawNonSpace = containsNonSpaceDiagByte(rem)
				}
				break
			}
			seg := rem[:nl]
			saw := b.feedDroppedTrackersLocked(seg, true)
			b.droppedTail = appendRollingDiagTail(b.droppedTail, seg, maxDroppedPEMTailBytes)
			sawPEM := b.droppedLineSawPEM || saw
			nonSpace := b.droppingSawNonSpace || containsNonSpaceDiagByte(seg)
			tailStr := strings.TrimSuffix(b.droppedTail, "\r")
			b.finishOverlongLineLocked(b.inPEMKeyBlock, nonSpace, sawPEM, tailStr)
			rem = rem[nl+1:]
			continue
		}
		nl := bytes.IndexByte(rem, '\n')
		var chunk []byte
		hasNewline := nl >= 0
		if hasNewline {
			chunk = rem[:nl]
			rem = rem[nl+1:]
		} else {
			chunk = rem
			rem = nil
		}
		if b.pending.Len()+len(chunk) > collectorMaxPendingDiagLineBytes {
			b.evictOverflowRawLinesLocked()
			startedInBlock := b.inPEMKeyBlock
			pendingBytes := append([]byte(nil), b.pending.Bytes()...)
			b.droppedPEMTail = ""
			b.overlongTracker.reset(b.pendingBearer, b.pendingBearerFold, b.pendingBearerFoldMin, b.pendingExplicitBearer, b.pendingExplicitAuthHeaderOnly)
			b.overlongSpaceTracker = overlongSpaceOnlyTracker{}
			b.resetOverlongLineMatcherLocked()
			b.initOverlongQuoteTrackerLocked(pendingBytes, chunk)
			saw1 := b.feedDroppedTrackersLocked(pendingBytes, false)
			saw2 := b.feedDroppedTrackersLocked(chunk, hasNewline)
			tail := appendRollingDiagTail("", pendingBytes, maxDroppedPEMTailBytes)
			tail = appendRollingDiagTail(tail, chunk, maxDroppedPEMTailBytes)
			nonSpace := containsNonSpaceDiagByte(pendingBytes) || containsNonSpaceDiagByte(chunk)
			b.pending.Reset()
			b.droppedOverlong = true
			sawPEM := saw1 || saw2
			if hasNewline {
				b.finishOverlongLineLocked(startedInBlock, nonSpace, sawPEM, strings.TrimSuffix(tail, "\r"))
			} else {
				b.droppingLine = true
				b.droppedLineSawPEM = sawPEM
				b.droppingSawNonSpace = nonSpace
				b.droppedTail = tail
			}
			continue
		}
		if len(chunk) > 0 {
			_, _ = b.pending.Write(chunk)
		}
		if hasNewline {
			rawPending := b.pending.String()
			line := strings.TrimSuffix(rawPending, "\r")
			b.pending.Reset()
			entryInPEM := b.inPEMKeyBlock
			entryBearer := b.pendingBearer
			entryFold := b.pendingBearerFold
			entryFoldMin := b.pendingBearerFoldMin
			entryExplicitBearer := b.pendingExplicitBearer
			entryExplicitAuthHeaderOnly := b.pendingExplicitAuthHeaderOnly
			entryExplicitAuthArray := b.pendingExplicitAuthArray
			entryQuote := b.pendingQuotedSecret
			entryLogfmt := b.pendingLogfmtQuoted
			clean, nextInBlock, nextPendingBearer, nextPendingFold, nextPendingFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, suppress, _, _, _ := sanitizePEMLineWithExplicitFoldMinOpts(
				line, entryInPEM, entryBearer, entryFold, entryFoldMin, entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray, entryQuote, entryLogfmt,
				b.preparedSecrets, b.redactedExporterForms, nil, false, true, true, true,
			)
			b.inPEMKeyBlock = nextInBlock
			b.pendingBearer = nextPendingBearer
			b.pendingBearerFold = nextPendingFold
			b.pendingBearerFoldMin = nextPendingFoldMin
			rawTail := rawNonPEMTail(line)
			eolBytes := len(rawPending) + 1 - len(line)
			switch {
			case nextInBlock:
				b.pendingExplicitBearer = false
				b.pendingExplicitAuthHeaderOnly = false
				b.pendingExplicitAuthArray = pendingAuthArrayState{}
			case nextPendingBearer:
				b.pendingExplicitAuthHeaderOnly = false
				b.pendingExplicitAuthArray = pendingAuthArrayState{}
				if !isBearerTrailerSpaceOnly(line) {
					b.pendingExplicitBearer = isPendingExplicitBearerHeaderLine(rawTail, clean) ||
						isFoldedBearerContinuationIntroLine(line, rawTail, clean, entryExplicitAuthHeaderOnly, entryExplicitAuthArray)
				}
			default:
				b.pendingExplicitBearer = false
				switch {
				case nextQuotedSecret != diagOpenQuoteNone || nextPendingFold:
					b.pendingExplicitAuthHeaderOnly = false
					b.pendingExplicitAuthArray = pendingAuthArrayState{}
				case trimRightJSONWhitespaceEndFrom(line, len(line), 0, false) == 0:
					if b.pendingExplicitAuthArray.active {
						b.pendingExplicitAuthArray.distToEOL = uint16(min(int(b.pendingExplicitAuthArray.distToEOL)+len(rawPending)+1, maxJSONAuthArrayLookbackBytes))
					}
				case trimRightJSONWhitespaceEndFrom(line, len(line), 0, true) == 0:
					switch {
					case b.pendingExplicitAuthArray.active && b.pendingExplicitAuthArray.quoteBS != 0:
						if b.pendingExplicitAuthArray.quoteBS == -1 {
							b.pendingExplicitAuthArray.quoteBS = -2
						}
						b.pendingExplicitAuthArray.distToEOL = uint16(min(int(b.pendingExplicitAuthArray.distToEOL)+len(rawPending)+1, maxJSONAuthArrayLookbackBytes))
					case b.pendingExplicitAuthHeaderOnly ||
						b.pendingExplicitAuthArray.headerMode == pendingAuthHeaderQuotedOnly ||
						b.pendingExplicitAuthArray.headerMode == pendingAuthHeaderEscapedOnly:
						b.pendingExplicitAuthHeaderOnly = false
						b.pendingExplicitAuthArray = pendingAuthArrayState{headerMode: pendingAuthHeaderEscapedOnly}
					default:
						b.pendingExplicitAuthHeaderOnly = false
						b.pendingExplicitAuthArray = pendingAuthArrayState{}
					}
				default:
					headerOnly, nextArr := detectPendingExplicitAuthHeaderAndArrayState(rawTail, clean, eolBytes)
					if !headerOnly && !nextArr.active && nextArr.headerMode == pendingAuthHeaderNone {
						switch {
						case entryExplicitAuthHeaderOnly || entryExplicitAuthArray.headerMode != pendingAuthHeaderNone:
							contTail := rawTail
							if rawTail != line {
								contTail = clean
							}
							if contArr, ok := detectContinuationAuthArrayFromPendingHeader(contTail, clean, eolBytes, entryExplicitAuthHeaderOnly, entryExplicitAuthArray.headerMode); ok {
								nextArr = contArr
							}
						case entryExplicitAuthArray.active:
							elemTail := rawTail
							if rawTail != line {
								elemTail = clean
							}
							if commaEnd, matchedCand, latchedQuoteBS, ok := matchPendingExplicitAuthArrayElementLine(elemTail, clean, int(entryExplicitAuthArray.quoteBS)); ok {
								nextDistToDelim := int(entryExplicitAuthArray.distToEOL) + commaEnd
								if nextDistToDelim < maxJSONAuthArrayLookbackBytes {
									nextArr = pendingAuthArrayState{
										active:          true,
										distToLastDelim: uint16(nextDistToDelim),
										distToEOL:       uint16(min(int(entryExplicitAuthArray.distToEOL)+len(matchedCand)+eolBytes, maxJSONAuthArrayLookbackBytes)),
										quoteBS:         int32(latchedQuoteBS),
									}
								}
							}
						}
					}
					b.pendingExplicitAuthHeaderOnly = headerOnly
					b.pendingExplicitAuthArray = nextArr
				}
			}
			b.pendingQuotedSecret = nextQuotedSecret
			switch {
			case nextInBlock:
				b.pendingLogfmtQuoted = false
			case nextQuotedSecret == diagOpenQuoteEscapedLogfmt:
				b.pendingLogfmtQuoted = true
			case suppress:
				b.pendingLogfmtQuoted = false
			default:
				b.pendingLogfmtQuoted = computeLineExitLogfmtQuoted(line, entryLogfmt || entryQuote == diagOpenQuoteEscapedLogfmt)
			}
			if b.nextRetainedMetaID == 0 {
				b.nextRetainedMetaID = 1
			}
			curLineMetaID := b.nextRetainedMetaID
			if resolvedShortFold {
				b.resolvePendingShortFoldLocked()
			} else if !continuedPrevFold || !nextPendingFold {
				b.pendingShortFold = nil
			}
			deferTok := ""
			if !b.truncated && !suppress && !nextInBlock && deferShortFold != nil && nextPendingFold {
				tokLen := deferShortFold.end - deferShortFold.start
				if tokLen > 0 && deferShortFold.end == len(line) && len(clean) >= tokLen {
					candTok := line[deferShortFold.start:deferShortFold.end]
					if clean[len(clean)-tokLen:] == candTok {
						deferTok = candTok
					}
				}
			}
			b.nextRetainedMetaID++
			handledOverflow := false
			appended := false
			if !suppress && b.retained.Len()+len(clean)+1 > collectorMaxDiagBytes {
				handledOverflow = b.tryMaterializeCompletedLineLocked(
					line, rawPending, clean, curLineMetaID,
					entryInPEM, entryBearer, entryFold, entryFoldMin, entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray,
					entryQuote, entryLogfmt, nextQuotedSecret, nextPendingFold, continuedPrevFold, deferTok,
					evictWriteBatchHysteresis,
				)
			}
			if !handledOverflow {
				cleanStart := b.retained.Len()
				appended = !suppress && b.appendRetainedLineLocked(clean)
				cleanEnd := b.retained.Len()
				if !b.truncated && appended && deferTok != "" {
					b.pendingShortFold = append(b.pendingShortFold, diagPendingShortFoldLine{
						metaID: curLineMetaID,
						token:  deferTok,
					})
				}
				if !b.truncated && appended {
					lineSegStart := 0
					if b.curSegID > 0 && b.curSegID-1 < len(b.omittedMarkers) {
						lineSegStart = b.omittedMarkers[b.curSegID-1].end
					}
					prevKnown, prevQuoted := false, false
					if cleanStart == lineSegStart {
						if b.curSegID == 0 {
							prevKnown = true
						}
					} else if len(b.retainedMeta) > 0 {
						pm := b.retainedMeta[len(b.retainedMeta)-1]
						if int(pm.cleanEnd) == cleanStart && (len(b.quoteBarriers) == 0 || b.quoteBarriers[len(b.quoteBarriers)-1].pos < cleanStart) {
							prevKnown = pm.exitLogfmtKnown
							prevQuoted = pm.exitLogfmt
						}
					}
					lineExitKnown, lineExitLogfmt := false, false
					if prevKnown && !entryInPEM && !nextInBlock &&
						entryQuote == diagOpenQuoteNone && nextQuotedSecret == diagOpenQuoteNone &&
						clean == line && !strings.Contains(clean, "[REDACTED") &&
						(len(b.quoteBarriers) == 0 || b.quoteBarriers[len(b.quoteBarriers)-1].pos < cleanStart) {
						lineExitKnown = true
						lineExitLogfmt = stepLogfmtQuotedSlice(clean, prevQuoted, true)
					}
					b.retainedMeta = append(b.retainedMeta, diagRetainedLineMeta{
						cleanStart:      int32(cleanStart),
						cleanEnd:        int32(cleanEnd),
						minID:           curLineMetaID,
						maxID:           curLineMetaID,
						inPEM:           entryInPEM,
						pendQuote:       entryQuote,
						exitQuote:       nextQuotedSecret,
						exitLogfmtKnown: lineExitKnown,
						exitLogfmt:      lineExitLogfmt,
					})
				}
				barrierAfter := false
				barrierEnterLogfmt := false
				effLine, _, _ := effectiveNonPEMDiagLine(line, entryInPEM)
				if appended && entryQuote != diagOpenQuoteNone && nextQuotedSecret == diagOpenQuoteNone && !nextInBlock && !isFreshDiagStructuredRecordLine(effLine) {
					closedInClean := false
					if entryQuote.isEscaped() {
						closedInClean = findClosingJSONEscapedQuote(clean) >= 0 || findEscapedQuoteOuterCloseFallback(clean, entryQuote == diagOpenQuoteEscapedLogfmt) >= 0
					} else {
						closedInClean = findClosingDoubleQuoteOnLine(clean) >= 0
					}
					if !closedInClean {
						// If a cross-boundary literal consumed this line's closing delimiter, record a
						// quote-state barrier so String()'s open-quote scanner stops at this boundary
						// without splitting multi-line literal/PEM redaction across adjacent retained lines.
						barrierEnterLogfmt = computeLineExitLogfmtQuoted(effLine, entryLogfmt || entryQuote == diagOpenQuoteEscapedLogfmt)
						b.quoteBarriers = append(b.quoteBarriers, diagQuoteBarrier{
							pos:               cleanEnd,
							enterLogfmtKnown:  true,
							enterLogfmtQuoted: barrierEnterLogfmt,
						})
						barrierAfter = true
					}
				}
				if !b.truncated && len(b.multilineSecrets) > 0 && (appended || suppress) {
					entryRawWithNL := rawPending + "\n"
					cEnd := cleanStart
					if appended {
						cEnd = cleanEnd
					}
					b.appendRawLineLocked(diagRawLineEntry{
						rawLine:                    line,
						rawWithNL:                  entryRawWithNL,
						cleanLine:                  clean,
						cleanStart:                 cleanStart,
						cleanEnd:                   cEnd,
						metaID:                     curLineMetaID,
						metaMinID:                  curLineMetaID,
						metaMaxID:                  curLineMetaID,
						inPEM:                      entryInPEM,
						pendBearer:                 entryBearer,
						pendFold:                   entryFold,
						pendFoldMin:                entryFoldMin,
						continuedShortFold:         continuedPrevFold,
						deferShortFoldTok:          deferTok,
						pendExplicitBearer:         entryExplicitBearer,
						pendExplicitAuthHeaderOnly: entryExplicitAuthHeaderOnly,
						pendExplicitAuthArray:      entryExplicitAuthArray,
						pendQuote:                  entryQuote,
						pendLogfmt:                 entryLogfmt,
						exitQuote:                  nextQuotedSecret,
						suppress:                   suppress,
						quoteBarrierAfter:          barrierAfter,
						quoteBarrierKnown:          barrierAfter,
						quoteBarrierLogfmt:         barrierEnterLogfmt,
						segID:                      b.curSegID,
					})
					b.rawBytes += len(entryRawWithNL)
					canCompleteML := !b.evictMatchDirty && b.canLineCompleteMultilineSecretLocked(line)
					b.advanceOverlongSegTrackersLocked(line, curLineMetaID, !suppress)
					if canCompleteML {
						b.evictMatchDirty = true
					}
					if b.rawBytes > collectorMaxDiagBytes+evictWriteBatchHysteresis {
						b.evictOverflowRawLinesLocked()
					}
				}
			} else if !b.truncated && len(b.overlongMLSpecs) > 0 {
				b.advanceOverlongSegTrackersLocked(line, curLineMetaID, true)
			}
			if b.retained.Len() > collectorMaxDiagBytes {
				b.truncateRetainedOverflowLocked()
			}
		}
	}
	if !b.truncated && b.rawBytes > collectorMaxDiagBytes {
		b.evictOverflowRawLinesLocked()
	}
	return len(p), nil
}

func extractRelativeDiagQuoteBarriers(barriers []diagQuoteBarrier, segStart, segEnd int) []diagQuoteBarrier {
	if len(barriers) == 0 || segEnd <= segStart {
		return nil
	}
	var out []diagQuoteBarrier
	last := 0
	for _, b := range barriers {
		if b.pos <= segStart || b.pos >= segEnd {
			continue
		}
		rel := b.pos - segStart
		if rel > last {
			out = append(out, diagQuoteBarrier{
				pos:               rel,
				enterLogfmtKnown:  b.enterLogfmtKnown,
				enterLogfmtQuoted: b.enterLogfmtQuoted,
			})
			last = rel
		} else if rel == last && len(out) > 0 {
			out[len(out)-1].enterLogfmtKnown = b.enterLogfmtKnown
			out[len(out)-1].enterLogfmtQuoted = b.enterLogfmtQuoted
		}
	}
	return out
}

func mergeSortedDiagIntervals(spans []diagSpan) []diagSpan {
	if len(spans) <= 1 {
		return spans
	}
	slices.SortFunc(spans, func(a, b diagSpan) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		return cmp.Compare(b.end, a.end)
	})
	merged := make([]diagSpan, 0, len(spans))
	cur := spans[0]
	for _, sp := range spans[1:] {
		if sp.start <= cur.end {
			if sp.end > cur.end {
				cur.end = sp.end
			}
			continue
		}
		merged = append(merged, cur)
		cur = sp
	}
	return append(merged, cur)
}

func (b *boundedDiagBuffer) evictWindowScanMultilineLocked(targetSegID, minScanBytes int) (matched bool, safeBytes int, scannedAll bool) {
	if len(b.rawLines) == 0 || len(b.multilineSecrets) == 0 {
		return false, 0, true
	}
	segStart := 0
	if targetSegID > 0 && targetSegID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[targetSegID-1].end
	}
	retainedBytes := b.retained.Bytes()
	firstCleanStart := clampDiagOffset(b.rawLines[0].cleanStart, segStart, len(retainedBytes))
	prefixLen := 0
	prefixStart := firstCleanStart
	if firstCleanStart > segStart && b.maxMultilineSecretLen > 0 {
		prefixStart = max(segStart, firstCleanStart-b.maxMultilineSecretLen)
		prefixLen = firstCleanStart - prefixStart
	}
	totalRaw := 0
	normTotal := 0
	j := 0
	firstNormLen := len(b.rawLines[0].rawLine) + 1
	scanTarget := max(firstNormLen, minScanBytes) + b.maxMultilineSecretLen
	for ; j < len(b.rawLines) && b.rawLines[j].segID == targetSegID; j++ {
		if j > 0 && normTotal >= scanTarget {
			break
		}
		normTotal += len(b.rawLines[j].rawLine) + 1
		totalRaw += len(b.rawLines[j].rawWithNL)
	}
	var win strings.Builder
	win.Grow(prefixLen + normTotal)
	if prefixLen > 0 {
		win.Write(retainedBytes[prefixStart:firstCleanStart])
	}
	for k := range j {
		win.WriteString(b.rawLines[k].rawLine)
		win.WriteByte('\n')
	}
	if len(collectLiteralSecretSpans(win.String(), b.multilineSecrets)) > 0 {
		return true, 0, false
	}
	if j < len(b.rawLines) && b.rawLines[j].segID != targetSegID {
		return false, totalRaw, false
	}
	scannedAll = j == len(b.rawLines)
	if normTotal > b.maxMultilineSecretLen {
		remNorm := normTotal - b.maxMultilineSecretLen
		safePhys := 0
		for k := 0; k < j && remNorm > 0; k++ {
			ent := b.rawLines[k]
			nLen := len(ent.rawLine) + 1
			if remNorm >= nLen {
				safePhys += len(ent.rawWithNL)
				remNorm -= nLen
			} else {
				safePhys += min(remNorm, len(ent.rawLine))
				remNorm = 0
			}
		}
		return false, safePhys, scannedAll
	}
	return false, 0, scannedAll
}

func clampDiagOffset(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func matchCleanRedactionMarkerAt(s string, pos int) (int, bool) {
	const prefix = "[REDACTED"
	if !strings.HasPrefix(s[pos:], prefix) {
		return 0, false
	}
	maxCheck := min(len(s), pos+40)
	for i := pos + len(prefix); i < maxCheck; i++ {
		c := s[i]
		if c == ']' {
			return i + 1, true
		}
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return 0, false
		}
	}
	return 0, false
}

func applyExtraSpansToPreservedTail(ent diagRawLineEntry, extraSpans []diagSpan) string {
	out, _ := applyExtraSpansToPreservedTailWithBarriers(ent, extraSpans)
	return out
}

type diagPreservedTailApplyMeta struct {
	usedFailClosed   bool
	failClosedRawEnd int
	leadCleanValid   bool
	leadCleanEnd     int
}

func applyExtraSpansToPreservedTailWithBarriers(ent diagRawLineEntry, extraSpans []diagSpan) (string, []diagQuoteBarrier) {
	out, mapped, _ := applyExtraSpansToPreservedTailWithBarriersMeta(ent, extraSpans)
	return out, mapped
}

func applyExtraSpansToPreservedTailWithBarriersMeta(ent diagRawLineEntry, extraSpans []diagSpan) (string, []diagQuoteBarrier, diagPreservedTailApplyMeta) {
	if ent.suppress {
		return "", nil, diagPreservedTailApplyMeta{}
	}
	if len(extraSpans) == 0 {
		var meta diagPreservedTailApplyMeta
		if mLen := leadingRedactedMarkerLen(ent.cleanLine); mLen > 0 {
			meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mLen}
		}
		return ent.cleanLine, ent.quoteBarriersRel, meta
	}
	if ent.collapsedPrefixLen > 0 && ent.collapsedPrefixLen <= len(ent.cleanLine) {
		cPref := ent.cleanLine[:ent.collapsedPrefixLen]
		var prefBarriers, tailBarriers []diagQuoteBarrier
		for _, br := range ent.quoteBarriersRel {
			if br.pos <= ent.collapsedPrefixLen {
				prefBarriers = append(prefBarriers, br)
			} else {
				tailBarriers = append(tailBarriers, diagQuoteBarrier{
					pos:               br.pos - ent.collapsedPrefixLen,
					enterLogfmtKnown:  br.enterLogfmtKnown,
					enterLogfmtQuoted: br.enterLogfmtQuoted,
				})
			}
		}
		tailEnt := ent
		tailEnt.cleanLine = ent.cleanLine[ent.collapsedPrefixLen:]
		tailEnt.collapsedPrefixLen = 0
		tailEnt.quoteBarriersRel = tailBarriers
		tailOut, mappedTailBarriers, _ := applyExtraSpansToPreservedTailWithBarriersMeta(tailEnt, extraSpans)
		for _, br := range mappedTailBarriers {
			prefBarriers = appendDiagQuoteBarrierRelSorted(prefBarriers, diagQuoteBarrier{
				pos:               ent.collapsedPrefixLen + br.pos,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
			})
		}
		var meta diagPreservedTailApplyMeta
		if mPref := leadingRedactedMarkerLen(cPref); mPref > 0 {
			meta = diagPreservedTailApplyMeta{
				leadCleanValid: true,
				leadCleanEnd:   mPref,
			}
		}
		return cPref + tailOut, prefBarriers, meta
	}
	merged := mergeSortedDiagIntervals(extraSpans)
	earliest := merged[0].start
	if earliest < 0 {
		earliest = 0
	}
	if earliest < len(ent.rawLine) {
		rawTail := ent.rawLine[earliest:]
		if len(ent.cleanLine) >= len(rawTail) && ent.cleanLine[len(ent.cleanLine)-len(rawTail):] == rawTail {
			shifted := make([]diagSpan, 0, len(merged))
			for _, sp := range merged {
				s := max(0, sp.start-earliest)
				e := min(len(rawTail), sp.end-earliest)
				if e > s {
					shifted = append(shifted, diagSpan{
						start: s,
						end:   e,
						kind:  sp.kind,
						repl:  sp.repl,
					})
				}
			}
			prefixLen := len(ent.cleanLine) - len(rawTail)
			mergedShifted := mergeDiagRedactionSpans(shifted)
			var meta diagPreservedTailApplyMeta
			if prefixLen == 0 {
				if len(mergedShifted) > 0 && mergedShifted[0].start == 0 {
					meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mergedShifted[0].end}
				}
			} else if mLen := leadingRedactedMarkerLen(ent.cleanLine); mLen > 0 && mLen <= prefixLen {
				// ent.cleanLine[:prefixLen] is prepended verbatim ahead of newTail, so the
				// leading marker in out corresponds only to ent.cleanLine[:mLen].
				meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mLen}
			}
			if len(ent.quoteBarriersRel) == 0 {
				newTail, _, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(rawTail, mergedShifted, nil, 0, nil, nil, 1)
				return ent.cleanLine[:prefixLen] + newTail, nil, meta
			}
			var outBarriers, tailBarriers []diagQuoteBarrier
			for _, br := range ent.quoteBarriersRel {
				if br.pos <= prefixLen {
					outBarriers = append(outBarriers, br)
				} else {
					tailBarriers = append(tailBarriers, diagQuoteBarrier{
						pos:               br.pos - prefixLen,
						enterLogfmtKnown:  br.enterLogfmtKnown,
						enterLogfmtQuoted: br.enterLogfmtQuoted,
					})
				}
			}
			newTail, mappedTail, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(rawTail, mergedShifted, tailBarriers, 0, nil, nil, 1)
			for _, br := range mappedTail {
				outBarriers = appendDiagQuoteBarrierRelSorted(outBarriers, diagQuoteBarrier{
					pos:               prefixLen + br.pos,
					enterLogfmtKnown:  br.enterLogfmtKnown,
					enterLogfmtQuoted: br.enterLogfmtQuoted,
				})
			}
			return ent.cleanLine[:prefixLen] + newTail, outBarriers, meta
		}
	}

	type diagCleanSeg struct {
		isMarker bool
		cStart   int
		cEnd     int
		rStart   int
		rEnd     int
		hasRaw   bool
	}
	clean := ent.cleanLine
	raw := ent.rawLine
	var segs []diagCleanSeg
	litStart := 0
	for pos := 0; pos < len(clean); {
		rel := strings.Index(clean[pos:], "[REDACTED")
		if rel < 0 {
			break
		}
		mStart := pos + rel
		if mEnd, ok := matchCleanRedactionMarkerAt(clean, mStart); ok {
			segs = append(segs, diagCleanSeg{cStart: litStart, cEnd: mStart})
			segs = append(segs, diagCleanSeg{isMarker: true, cStart: mStart, cEnd: mEnd})
			litStart = mEnd
			pos = mEnd
			continue
		}
		pos = mStart + len("[REDACTED")
	}
	segs = append(segs, diagCleanSeg{cStart: litStart, cEnd: len(clean)})
	numMarkers := (len(segs) - 1) / 2

	lastEnd := min(len(raw), merged[len(merged)-1].end)
	failClosedPreserved := func() (string, []diagQuoteBarrier, diagPreservedTailApplyMeta) {
		prefix := ""
		if !ent.trimmedTail && earliest <= len(raw) && strings.HasPrefix(clean, raw[:earliest]) {
			prefix = raw[:earliest]
		}
		suffix := ""
		if lastEnd <= len(raw) && strings.HasSuffix(clean, raw[lastEnd:]) {
			suffix = raw[lastEnd:]
		}
		outStr := prefix + "[REDACTED]" + suffix
		var failMeta diagPreservedTailApplyMeta
		if prefix == "" {
			rawEnd := len(raw)
			if suffix != "" {
				rawEnd = lastEnd
			}
			failMeta = diagPreservedTailApplyMeta{
				usedFailClosed:   true,
				failClosedRawEnd: rawEnd,
				leadCleanValid:   true,
				leadCleanEnd:     len(clean) - len(suffix),
			}
		} else if mLen := leadingRedactedMarkerLen(prefix); mLen > 0 {
			failMeta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mLen}
		}
		if len(ent.quoteBarriersRel) == 0 {
			return outStr, nil, failMeta
		}
		suffixCleanStart := len(clean) - len(suffix)
		newSuffixStart := len(prefix) + len("[REDACTED]")
		var mapped []diagQuoteBarrier
		hasSnapped := false
		snappedFalse := false
		snappedEmitted := false
		flushSnapped := func() {
			if hasSnapped && !snappedEmitted {
				mapped = appendDiagQuoteBarrierRelSorted(mapped, diagQuoteBarrier{
					pos:              newSuffixStart,
					enterLogfmtKnown: snappedFalse,
				})
				snappedEmitted = true
			}
		}
		for _, br := range ent.quoteBarriersRel {
			switch {
			case br.pos <= len(prefix):
				mapped = appendDiagQuoteBarrierRelSorted(mapped, br)
			case suffix != "" && br.pos >= suffixCleanStart:
				flushSnapped()
				mapped = appendDiagQuoteBarrierRelSorted(mapped, diagQuoteBarrier{
					pos:               newSuffixStart + (br.pos - suffixCleanStart),
					enterLogfmtKnown:  br.enterLogfmtKnown,
					enterLogfmtQuoted: br.enterLogfmtQuoted,
				})
			default:
				hasSnapped = true
				snappedFalse = br.enterLogfmtKnown && !br.enterLogfmtQuoted
			}
		}
		flushSnapped()
		return outStr, mapped, failMeta
	}

	if numMarkers == 0 {
		return failClosedPreserved()
	}

	tailIdx := 2 * numMarkers
	tailLit := clean[segs[tailIdx].cStart:segs[tailIdx].cEnd]
	if !strings.HasSuffix(raw, tailLit) {
		return failClosedPreserved()
	}
	rawRight := len(raw) - len(tailLit)
	segs[tailIdx].rStart = rawRight
	segs[tailIdx].rEnd = len(raw)
	segs[tailIdx].hasRaw = true

	unalignedRawRight := -1
	for i := numMarkers - 1; i >= 0; i-- {
		groupEnd := i
		for i > 0 && segs[2*i].cStart == segs[2*i].cEnd {
			i--
		}
		litIdx := 2 * i
		litStr := clean[segs[litIdx].cStart:segs[litIdx].cEnd]
		if litStr == "" {
			rLo := -1
			if !ent.trimmedTail {
				rLo = 0
				segs[litIdx].rStart = 0
				segs[litIdx].rEnd = 0
				segs[litIdx].hasRaw = true
			}
			for m := i; m <= groupEnd; m++ {
				mIdx := 2*m + 1
				segs[mIdx].rStart = rLo
				segs[mIdx].rEnd = rawRight
				segs[mIdx].hasRaw = true
			}
			break
		}
		matchedLit := false
		matchedStart := -1
		if rawRight >= 1 {
			if !ent.trimmedTail && i == 0 {
				if len(litStr) <= rawRight-1 && strings.HasPrefix(raw, litStr) {
					matchedStart = 0
					matchedLit = true
				}
			} else if idx := strings.LastIndex(raw[:rawRight-1], litStr); idx >= 0 {
				if strings.Index(raw[:rawRight-1], litStr) != idx {
					return failClosedPreserved()
				}
				matchedStart = idx
				matchedLit = true
			}
		}
		if !matchedLit {
			unalignedRawRight = rawRight
			for m := i; m <= groupEnd; m++ {
				mIdx := 2*m + 1
				segs[mIdx].rStart = -1
				segs[mIdx].rEnd = rawRight
				segs[mIdx].hasRaw = true
			}
			break
		}
		segs[litIdx].rStart = matchedStart
		segs[litIdx].rEnd = matchedStart + len(litStr)
		segs[litIdx].hasRaw = true
		for m := i; m <= groupEnd; m++ {
			mIdx := 2*m + 1
			segs[mIdx].rStart = matchedStart + len(litStr)
			segs[mIdx].rEnd = rawRight
			segs[mIdx].hasRaw = true
		}
		rawRight = matchedStart
	}

	var cleanSpans []diagSpan
	for _, sp := range merged {
		if unalignedRawRight >= 0 && sp.start < unalignedRawRight {
			return failClosedPreserved()
		}
		cMin := len(clean) + 1
		cMax := -1
		for _, seg := range segs {
			if !seg.hasRaw {
				continue
			}
			if !seg.isMarker {
				if sp.end > seg.rStart && sp.start < seg.rEnd {
					sOff := max(0, sp.start-seg.rStart)
					eOff := min(seg.rEnd-seg.rStart, sp.end-seg.rStart)
					cMin = min(cMin, seg.cStart+sOff)
					cMax = max(cMax, seg.cStart+eOff)
				}
				continue
			}
			if sp.start < seg.rEnd && sp.end > seg.rStart {
				cMin = min(cMin, seg.cStart)
				cMax = max(cMax, seg.cEnd)
			}
		}
		if cMax <= cMin || cMin < 0 || cMax > len(clean) {
			return failClosedPreserved()
		}
		for _, seg := range segs {
			if !seg.isMarker || clean[seg.cStart:seg.cEnd] != sp.repl {
				continue
			}
			if seg.cEnd == cMin {
				cMin = seg.cStart
			} else if seg.cStart == cMax {
				cMax = seg.cEnd
			}
		}
		cleanSpans = append(cleanSpans, diagSpan{
			start: cMin,
			end:   cMax,
			kind:  sp.kind,
			repl:  sp.repl,
		})
	}
	mergedClean := mergeDiagRedactionSpans(cleanSpans)
	out, mapped, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(clean, mergedClean, ent.quoteBarriersRel, 0, nil, nil, 1)
	var meta diagPreservedTailApplyMeta
	if len(mergedClean) > 0 && mergedClean[0].start == 0 {
		meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mergedClean[0].end}
	} else if mLen := leadingRedactedMarkerLen(clean); mLen > 0 {
		meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mLen}
	}
	return out, mapped, meta
}

func appendDiagQuoteBarrierWithMinPosSorted(barriers []diagQuoteBarrier, br diagQuoteBarrier, minPos int) []diagQuoteBarrier {
	if br.pos < minPos {
		return barriers
	}
	n := len(barriers)
	if n == 0 || br.pos > barriers[n-1].pos {
		return append(barriers, br)
	}
	idx, found := slices.BinarySearchFunc(barriers, br.pos, func(item diagQuoteBarrier, target int) int {
		return cmp.Compare(item.pos, target)
	})
	if found {
		barriers[idx] = br
		return barriers
	}
	return slices.Insert(barriers, idx, br)
}

func appendDiagQuoteBarrierSorted(barriers []diagQuoteBarrier, br diagQuoteBarrier) []diagQuoteBarrier {
	return appendDiagQuoteBarrierWithMinPosSorted(barriers, br, 1)
}

func appendDiagQuoteBarrierRelSorted(barriers []diagQuoteBarrier, br diagQuoteBarrier) []diagQuoteBarrier {
	return appendDiagQuoteBarrierWithMinPosSorted(barriers, br, 0)
}

func splitCollapsedPrefixBarriers(barriers []diagQuoteBarrier, cPrefLen int) (prefixBarriers, tailBarriers []diagQuoteBarrier, hasPrefSnap, prefSnapKnown, prefSnapQuoted bool) {
	for _, br := range barriers {
		if br.pos <= cPrefLen {
			prefixBarriers = append(prefixBarriers, br)
			hasPrefSnap = true
			prefSnapKnown = br.enterLogfmtKnown
			prefSnapQuoted = br.enterLogfmtKnown && br.enterLogfmtQuoted
		} else {
			tailBarriers = append(tailBarriers, diagQuoteBarrier{
				pos:               br.pos - cPrefLen,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
			})
		}
	}
	return prefixBarriers, tailBarriers, hasPrefSnap, prefSnapKnown, prefSnapQuoted
}

func populateEntryBarriersFromRebuilt(
	ent *diagRawLineEntry,
	segStart int,
	rm diagRetainedLineMeta,
	lineLen int,
	rebuiltBarriers []diagQuoteBarrier,
) {
	ent.quoteBarriersRel = nil
	ent.quoteBarrierAfter = false
	ent.quoteBarrierKnown = false
	ent.quoteBarrierLogfmt = false
	relStart := int(rm.cleanStart) - segStart
	relEnd := int(rm.cleanEnd) - segStart
	for _, br := range rebuiltBarriers {
		if (br.pos > relStart || (br.pos == relStart && relStart > 0)) && br.pos <= relStart+lineLen {
			ent.quoteBarriersRel = appendDiagQuoteBarrierRelSorted(ent.quoteBarriersRel, diagQuoteBarrier{
				pos:               br.pos - relStart,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
			})
		} else if br.pos == relEnd {
			ent.quoteBarrierAfter = true
			ent.quoteBarrierKnown = br.enterLogfmtKnown
			ent.quoteBarrierLogfmt = br.enterLogfmtQuoted
		}
	}
}

func suppressedAnchorOffsetInRebuilt(
	segStart, fallbackEnd, allIdx int,
	rebuiltLineMetaIdx []int,
	rebuiltMeta []diagRetainedLineMeta,
) int {
	for nextAll := max(allIdx+1, 0); nextAll < len(rebuiltLineMetaIdx); nextAll++ {
		if nm := rebuiltLineMetaIdx[nextAll]; nm >= 0 && nm < len(rebuiltMeta) {
			return int(rebuiltMeta[nm].cleanStart)
		}
	}
	for prevAll := min(allIdx-1, len(rebuiltLineMetaIdx)-1); prevAll >= 0; prevAll-- {
		if pm := rebuiltLineMetaIdx[prevAll]; pm >= 0 && pm < len(rebuiltMeta) {
			return int(rebuiltMeta[pm].cleanEnd)
		}
	}
	if len(rebuiltMeta) > 0 {
		return fallbackEnd
	}
	return segStart
}

func (b *boundedDiagBuffer) materializeSegmentBeforeEvictLocked(targetSegID int) bool {
	if len(b.rawLines) == 0 || len(b.multilineSecrets) == 0 {
		return false
	}
	segStart := 0
	segEntryInLogfmt := false
	if targetSegID > 0 && targetSegID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[targetSegID-1].end
		mPrev := b.omittedMarkers[targetSegID-1]
		segEntryInLogfmt = mPrev.exitLogfmt || mPrev.exitQuote == diagOpenQuoteEscapedLogfmt
	}
	segEnd := b.retained.Len()
	if targetSegID < len(b.omittedMarkers) {
		segEnd = b.omittedMarkers[targetSegID].start
	}
	kEnd := 0
	for kEnd < len(b.rawLines) && b.rawLines[kEnd].segID == targetSegID {
		kEnd++
	}
	if kEnd == 0 || segEnd <= segStart {
		return false
	}
	retainedFull := b.retained.String()
	outStr, _, _, _, rebuiltBarriers, rebuiltMeta, lastMatchedRawIdx, rebuiltLineMetaIdx, evictMeta := sanitizeSegmentWithMultilineRecoveryFull(
		retainedFull,
		segStart,
		segEnd,
		b.rawLines[:kEnd],
		segEntryInLogfmt,
		false, "", "", false, false, false, diagOpenQuoteNone, false, false,
		b.quoteBarriers,
		b.retainedMeta,
		b.preparedSecrets,
		b.multilineSecrets,
		b.redactedExporterForms,
	)

	// Re-materialize only through the last matched raw line so unclosed trailing lines for a
	// subsequent multiline secret are not collapsed or dropped from b.rawLines.
	subEnd := segEnd
	matCount := kEnd
	dropCount := kEnd
	if lastMatchedRawIdx < 0 {
		matCount = 0
		dropCount = 0
		pEnd := clampDiagOffset(b.rawLines[0].cleanEnd, segStart, segEnd)
		if pEnd <= segStart {
			return false
		}
		if pEnd < segEnd {
			subEnd = pEnd
			outStr, _, _, _, rebuiltBarriers, rebuiltMeta, _, rebuiltLineMetaIdx, evictMeta = sanitizeSegmentWithMultilineRecoveryFull(
				retainedFull,
				segStart,
				subEnd,
				b.rawLines[:1],
				segEntryInLogfmt,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				b.quoteBarriers,
				b.retainedMeta,
				b.preparedSecrets,
				b.multilineSecrets,
				b.redactedExporterForms,
			)
		}
	} else {
		needOwnerExtension := b.rawLines[lastMatchedRawIdx].collapsedIntoNext
		if !needOwnerExtension && b.rawLines[lastMatchedRawIdx].suppress {
			for prev := lastMatchedRawIdx - 1; prev >= 0; prev-- {
				if b.rawLines[prev].suppress {
					continue
				}
				needOwnerExtension = b.rawLines[prev].collapsedIntoNext || b.rawLines[prev].quoteBarrierAfter
				break
			}
		}
		if needOwnerExtension {
			for lastMatchedRawIdx+1 < kEnd && (b.rawLines[lastMatchedRawIdx].collapsedIntoNext || b.rawLines[lastMatchedRawIdx].suppress) {
				lastMatchedRawIdx++
			}
		}
		matCount = lastMatchedRawIdx + 1
		if lastMatchedRawIdx+1 < kEnd {
			pEnd := segStart
			for j := lastMatchedRawIdx; j >= 0; j-- {
				if !b.rawLines[j].suppress {
					pEnd = clampDiagOffset(b.rawLines[j].cleanEnd, segStart, segEnd)
					break
				}
			}
			if pEnd <= segStart {
				b.captureSafePrefixesBeforeRawDropLocked(b.rawLines[:matCount])
				// All matched lines were suppressed in b.retained; keep trailing overlap lines within maxMLLen if rawBytes fits.
				keepFrom := matCount
				rawAfterMatched := b.rawBytes
				for j := range matCount {
					rawAfterMatched -= len(b.rawLines[j].rawWithNL)
				}
				if b.maxMultilineSecretLen > 0 && rawAfterMatched < b.maxMultilineSecretLen {
					accNorm := 0
					for j := matCount; j < kEnd; j++ {
						accNorm += len(b.rawLines[j].rawLine) + 1
					}
					for cand := lastMatchedRawIdx; cand >= 1; cand-- {
						candPhys := len(b.rawLines[cand].rawWithNL)
						candNorm := len(b.rawLines[cand].rawLine) + 1
						if rawAfterMatched+candPhys > collectorMaxDiagBytes || accNorm+candNorm > b.maxMultilineSecretLen {
							break
						}
						rawAfterMatched += candPhys
						accNorm += candNorm
						keepFrom = cand
					}
				}
				if keepFrom == 0 {
					keepFrom = 1
				}
				for j := range keepFrom {
					b.rawBytes -= len(b.rawLines[j].rawWithNL)
					b.rawLines[j] = diagRawLineEntry{}
				}
				for j := keepFrom; j < matCount; j++ {
					anchor := clampDiagOffset(b.rawLines[j].cleanStart, segStart, segEnd)
					b.rawLines[j].overlapPreserved = true
					b.rawLines[j].collapsedPrefixLen = 0
					b.rawLines[j].collapsedPrefixContrib = false
					b.rawLines[j].collapsedAppliedSpans = nil
					b.rawLines[j].collapsedAppliedCross = false
					b.rawLines[j].cleanLine = ""
					b.rawLines[j].cleanStart = anchor
					b.rawLines[j].cleanEnd = anchor
				}
				b.rawLines = b.rawLines[keepFrom:]
				return true
			}
			if pEnd < segEnd {
				subEnd = pEnd
				outStr, _, _, _, rebuiltBarriers, rebuiltMeta, _, rebuiltLineMetaIdx, evictMeta = sanitizeSegmentWithMultilineRecoveryFull(
					retainedFull,
					segStart,
					subEnd,
					b.rawLines[:matCount],
					segEntryInLogfmt,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					b.quoteBarriers,
					b.retainedMeta,
					b.preparedSecrets,
					b.multilineSecrets,
					b.redactedExporterForms,
				)
			}
		}
		b.captureSafePrefixesBeforeRawDropLocked(b.rawLines[:matCount])
		// Keep matched trailing lines whose normalized bytes lie within maxMultilineSecretLen of the
		// active raw window end so overlapping multiline literals (e.g. A\nB and B\nC) retain shared lines.
		keepFrom := matCount
		rawAfter := b.rawBytes
		for j := range matCount {
			rawAfter -= len(b.rawLines[j].rawWithNL)
		}
		if b.maxMultilineSecretLen > 0 && rawAfter <= collectorMaxDiagBytes {
			accNorm := 0
			for j := matCount; j < len(b.rawLines); j++ {
				accNorm += len(b.rawLines[j].rawLine) + 1
			}
			for cand := lastMatchedRawIdx; cand >= 1; cand-- {
				candPhys := len(b.rawLines[cand].rawWithNL)
				candNorm := len(b.rawLines[cand].rawLine) + 1
				if rawAfter+candPhys > collectorMaxDiagBytes || accNorm >= b.maxMultilineSecretLen {
					break
				}
				rawAfter += candPhys
				accNorm += candNorm
				keepFrom = cand
			}
		}
		dropCount = keepFrom
	}

	oldSegLen := subEnd - segStart
	retainedChanged := len(outStr) != oldSegLen || outStr != retainedFull[segStart:subEnd]
	if !retainedChanged && dropCount == 0 {
		return false
	}
	delta := len(outStr) - oldSegLen

	if retainedChanged {
		var nextBuf bytes.Buffer
		if newLen := b.retained.Len() + delta; newLen > 0 {
			nextBuf.Grow(newLen)
		}
		nextBuf.WriteString(retainedFull[:segStart])
		nextBuf.WriteString(outStr)
		nextBuf.WriteString(retainedFull[subEnd:])
		b.retained = nextBuf

		for i := targetSegID; i < len(b.omittedMarkers); i++ {
			b.omittedMarkers[i].start += delta
			b.omittedMarkers[i].end += delta
		}

		var nextBarriers []diagQuoteBarrier
		for _, br := range b.quoteBarriers {
			if br.pos <= segStart {
				nextBarriers = append(nextBarriers, br)
			}
		}
		for _, relBr := range rebuiltBarriers {
			absBr := diagQuoteBarrier{
				pos:               segStart + relBr.pos,
				enterLogfmtKnown:  relBr.enterLogfmtKnown,
				enterLogfmtQuoted: relBr.enterLogfmtQuoted,
			}
			if absBr.pos > segStart && absBr.pos <= segStart+len(outStr) {
				nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, absBr)
			}
		}
		suffix := retainedFull[subEnd:]
		suffixStartsLine := (len(outStr) > 0 && outStr[len(outStr)-1] == '\n') ||
			(len(outStr) == 0 && (segStart == 0 || retainedFull[segStart-1] == '\n'))
		suffixUnknown := false
		if len(nextBarriers) > 0 && len(b.quoteBarriers) > 0 && b.quoteBarriers[len(b.quoteBarriers)-1].pos >= subEnd {
			lastB := nextBarriers[len(nextBarriers)-1]
			if !lastB.enterLogfmtKnown && !lastB.untypedInherit {
				outStartAfterMidLine := func() int {
					if segStart > 0 && retainedFull[segStart-1] != '\n' {
						if nl := strings.IndexByte(outStr, '\n'); nl >= 0 {
							return nl + 1
						}
						return len(outStr)
					}
					return 0
				}
				switch {
				case lastB.pos > segStart && lastB.pos <= segStart+len(outStr):
					relFrom := lastB.pos - segStart
					known, _ := advanceUnknownAcrossStructuredLines(outStr, false, relFrom, relFrom, len(outStr))
					suffixUnknown = !known
				case lastB.pos == segStart:
					outFrom := outStartAfterMidLine()
					known, _ := advanceUnknownAcrossStructuredLines(outStr, false, outFrom, outFrom, len(outStr))
					suffixUnknown = !known
				case lastB.pos < segStart:
					known, _ := advanceUnknownAcrossStructuredLines(retainedFull, false, 0, lastB.pos, segStart)
					if !known {
						outFrom := outStartAfterMidLine()
						known, _ = advanceUnknownAcrossStructuredLines(outStr, false, outFrom, outFrom, len(outStr))
					}
					suffixUnknown = !known
				}
			}
		}
		suffixCursor := 0
		if !suffixStartsLine {
			if nl := strings.IndexByte(suffix, '\n'); nl >= 0 {
				suffixCursor = nl + 1
			} else {
				suffixCursor = len(suffix)
			}
		}
		advanceSuffixCursorPastRel := func(relPos int) {
			if suffixCursor >= relPos {
				return
			}
			if (relPos == 0 && suffixStartsLine) || (relPos > 0 && relPos <= len(suffix) && suffix[relPos-1] == '\n') {
				suffixCursor = relPos
			} else if relPos < len(suffix) {
				if nl := strings.IndexByte(suffix[relPos:], '\n'); nl >= 0 {
					suffixCursor = relPos + nl + 1
				} else {
					suffixCursor = len(suffix)
				}
			}
		}
		prevRel := 0
		for _, br := range b.quoteBarriers {
			if br.pos < subEnd {
				continue
			}
			relPos := br.pos - subEnd
			suffixKnown := !suffixUnknown
			suffixKnown, suffixCursor = advanceUnknownAcrossStructuredLines(suffix, suffixKnown, suffixCursor, prevRel, relPos)
			suffixUnknown = !suffixKnown
			prevRel = relPos

			mappedPos := br.pos + delta
			if suffixUnknown {
				atLineStart := (relPos == 0 && suffixStartsLine) ||
					(relPos > 0 && relPos <= len(suffix) && suffix[relPos-1] == '\n')
				if atLineStart && relPos < len(suffix) && nextLineStartsStructuredRecord(suffix, relPos) {
					suffixUnknown = false
					nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
						pos:               mappedPos,
						enterLogfmtKnown:  true,
						enterLogfmtQuoted: false,
					})
					continue
				}
				if br.enterLogfmtKnown || br.untypedInherit {
					continue
				}
			}
			if !br.enterLogfmtKnown && !br.untypedInherit {
				suffixUnknown = true
				advanceSuffixCursorPastRel(relPos)
			}
			if br.pos == subEnd && len(nextBarriers) > 0 && nextBarriers[len(nextBarriers)-1].pos == mappedPos &&
				!nextBarriers[len(nextBarriers)-1].enterLogfmtKnown && !nextBarriers[len(nextBarriers)-1].untypedInherit {
				continue
			}
			nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
				pos:               mappedPos,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
				untypedInherit:    br.untypedInherit,
			})
		}
		b.quoteBarriers = nextBarriers

		var nextMeta []diagRetainedLineMeta
		for _, m := range b.retainedMeta {
			if int(m.cleanEnd) <= segStart {
				nextMeta = append(nextMeta, m)
			}
		}
		nextMeta = append(nextMeta, rebuiltMeta...)
		for _, m := range b.retainedMeta {
			if int(m.cleanStart) >= subEnd {
				m.cleanStart += int32(delta)
				m.cleanEnd += int32(delta)
				nextMeta = append(nextMeta, m)
			}
		}
		b.retainedMeta = nextMeta
	}

	if dropCount < matCount {
		if len(rebuiltLineMetaIdx) == 0 || len(rebuiltMeta) == 0 {
			dropCount = matCount
		} else {
			prefixCount := len(rebuiltLineMetaIdx) - matCount
			if prefixCount < 0 {
				prefixCount = 0
			}
			// Compute last line index contributing to each rebuiltMeta entry so collapsed runs emit cleanLine once.
			lastLineForMeta := make([]int, len(rebuiltMeta))
			for i := range lastLineForMeta {
				lastLineForMeta[i] = -1
			}
			for allIdx, mIdx := range rebuiltLineMetaIdx {
				if mIdx >= 0 && mIdx < len(lastLineForMeta) {
					lastLineForMeta[mIdx] = allIdx
				}
			}
			for j := dropCount; j < matCount; j++ {
				allIdx := prefixCount + j
				if j < len(evictMeta.segLineAllIdx) {
					allIdx = evictMeta.segLineAllIdx[j]
				}
				mIdx := -1
				if allIdx < len(rebuiltLineMetaIdx) {
					mIdx = rebuiltLineMetaIdx[allIdx]
				}
				b.rawLines[j].overlapPreserved = true
				b.rawLines[j].trimmedTail = false
				if mIdx < 0 || mIdx >= len(rebuiltMeta) {
					b.rawLines[j].quoteBarriersRel = nil
					b.rawLines[j].quoteBarrierAfter = false
					b.rawLines[j].quoteBarrierKnown = false
					b.rawLines[j].quoteBarrierLogfmt = false
					b.rawLines[j].suppress = true
					b.rawLines[j].collapsedIntoNext = false
					b.rawLines[j].collapsedPrefixLen = 0
					b.rawLines[j].collapsedPrefixContrib = false
					b.rawLines[j].collapsedAppliedSpans = nil
					b.rawLines[j].collapsedAppliedCross = false
					anchor := suppressedAnchorOffsetInRebuilt(segStart, segStart+len(outStr), allIdx, rebuiltLineMetaIdx, rebuiltMeta)
					b.rawLines[j].cleanLine = ""
					b.rawLines[j].cleanStart = anchor
					b.rawLines[j].cleanEnd = anchor
					continue
				}
				rm := rebuiltMeta[mIdx]
				b.rawLines[j].suppress = false
				b.rawLines[j].metaMinID = rm.minID
				b.rawLines[j].metaMaxID = rm.maxID
				if lastLineForMeta[mIdx] != allIdx {
					b.rawLines[j].quoteBarriersRel = nil
					b.rawLines[j].quoteBarrierAfter = false
					b.rawLines[j].quoteBarrierKnown = false
					b.rawLines[j].quoteBarrierLogfmt = false
					if !b.rawLines[j].collapsedIntoNext {
						if allIdx < len(evictMeta.collapsedAppliedSpans) {
							b.rawLines[j].collapsedAppliedSpans = evictMeta.collapsedAppliedSpans[allIdx]
						}
						b.rawLines[j].collapsedAppliedCross = allIdx < len(evictMeta.collapsedAppliedCross) && evictMeta.collapsedAppliedCross[allIdx]
					}
					b.rawLines[j].collapsedIntoNext = true
					b.rawLines[j].collapsedPrefixLen = 0
					b.rawLines[j].collapsedPrefixContrib = b.rawLines[j].collapsedPrefixContrib || (allIdx < len(evictMeta.collapsedContribs) && evictMeta.collapsedContribs[allIdx])
					b.rawLines[j].cleanLine = ""
					b.rawLines[j].cleanStart = int(rm.cleanStart)
					b.rawLines[j].cleanEnd = int(rm.cleanStart)
				} else {
					relStart := int(rm.cleanStart) - segStart
					relEnd := int(rm.cleanEnd) - segStart
					var lineStr string
					if relStart >= 0 && relEnd <= len(outStr) && relStart < relEnd {
						lineStr = strings.TrimSuffix(outStr[relStart:relEnd], "\n")
					}
					b.rawLines[j].collapsedIntoNext = false
					b.rawLines[j].collapsedPrefixLen = int(rm.collapsedPrefixLen)
					b.rawLines[j].collapsedPrefixContrib = false
					b.rawLines[j].collapsedAppliedSpans = nil
					b.rawLines[j].collapsedAppliedCross = false
					b.rawLines[j].cleanLine = lineStr
					b.rawLines[j].cleanStart = int(rm.cleanStart)
					b.rawLines[j].cleanEnd = int(rm.cleanEnd)
					populateEntryBarriersFromRebuilt(&b.rawLines[j], segStart, rm, len(lineStr), rebuiltBarriers)
				}
			}
		}
	}

	for j := matCount; j < len(b.rawLines); j++ {
		b.rawLines[j].cleanStart += delta
		b.rawLines[j].cleanEnd += delta
	}
	for j := range dropCount {
		b.rawBytes -= len(b.rawLines[j].rawWithNL)
		b.rawLines[j] = diagRawLineEntry{}
	}
	b.rawLines = b.rawLines[dropCount:]

	// Fail closed when replacement expands past collectorMaxDiagBytes: apply the redaction
	// and truncate the excess retained suffix cleanly rather than popping unredacted lines.
	if b.retained.Len() > collectorMaxDiagBytes {
		b.truncateRetainedOverflowLocked()
	}
	return true
}

func (b *boundedDiagBuffer) truncateRetainedOverflowLocked() {
	if b.retained.Len() <= collectorMaxDiagBytes {
		return
	}
	b.markTruncatedLocked()
	kept := b.retained.Bytes()[:collectorMaxDiagBytes]
	truncEnd := len(kept)
	if lastNL := bytes.LastIndexByte(kept, '\n'); lastNL >= 0 {
		truncEnd = lastNL + 1
	}
	truncatedCopy := append([]byte(nil), kept[:truncEnd]...)
	b.retained.Reset()
	b.retained.Write(truncatedCopy)

	keepMarkers := 0
	for keepMarkers < len(b.omittedMarkers) && b.omittedMarkers[keepMarkers].end <= truncEnd {
		keepMarkers++
	}
	b.omittedMarkers = b.omittedMarkers[:keepMarkers]
	if b.curSegID > keepMarkers {
		b.curSegID = keepMarkers
	}

	var prunedBarriers []diagQuoteBarrier
	for _, br := range b.quoteBarriers {
		if br.pos <= truncEnd {
			prunedBarriers = append(prunedBarriers, br)
		}
	}
	b.quoteBarriers = prunedBarriers

	var prunedMeta []diagRetainedLineMeta
	for _, m := range b.retainedMeta {
		if int(m.cleanEnd) <= truncEnd {
			prunedMeta = append(prunedMeta, m)
		}
	}
	b.retainedMeta = prunedMeta

	keepRaw := 0
	for keepRaw < len(b.rawLines) {
		if b.rawLines[keepRaw].cleanEnd > truncEnd || b.rawLines[keepRaw].cleanStart > truncEnd {
			break
		}
		keepRaw++
	}
	for j := keepRaw; j < len(b.rawLines); j++ {
		b.rawBytes -= len(b.rawLines[j].rawWithNL)
		b.rawLines[j] = diagRawLineEntry{}
	}
	b.rawLines = b.rawLines[:keepRaw]
}

func (b *boundedDiagBuffer) resolvePendingShortFoldLocked() {
	if len(b.pendingShortFold) == 0 || b.truncated {
		b.pendingShortFold = nil
		return
	}
	pending := b.pendingShortFold
	b.pendingShortFold = nil

	buf := b.retained.Bytes()
	type foldPatch struct {
		metaID   int32
		metaIdx  int
		posStart int
		posEnd   int
		delta    int
		tokLen   int
		token    string
	}
	var patches []foldPatch
	for _, ps := range pending {
		if ps.token == "" {
			continue
		}
		mIdx, found := slices.BinarySearchFunc(b.retainedMeta, ps.metaID, func(m diagRetainedLineMeta, id int32) int {
			if m.maxID < id {
				return -1
			}
			if m.minID > id {
				return 1
			}
			return 0
		})
		if !found {
			continue
		}
		m := b.retainedMeta[mIdx]
		posEnd := int(m.cleanEnd)
		if posEnd > int(m.cleanStart) && posEnd <= len(buf) && buf[posEnd-1] == '\n' {
			posEnd--
		}
		if posEnd > int(m.cleanStart) && posEnd <= len(buf) && buf[posEnd-1] == '\r' {
			posEnd--
		}
		tokLen := len(ps.token)
		posStart := posEnd - tokLen
		if posStart < int(m.cleanStart)+int(m.collapsedPrefixLen) || posEnd > len(buf) {
			continue
		}
		if string(buf[posStart:posEnd]) != ps.token {
			continue
		}
		if len(patches) > 0 && posStart < patches[len(patches)-1].posEnd {
			continue
		}
		patches = append(patches, foldPatch{
			metaID:   ps.metaID,
			metaIdx:  mIdx,
			posStart: posStart,
			posEnd:   posEnd,
			delta:    len("[REDACTED]") - tokLen,
			tokLen:   tokLen,
			token:    ps.token,
		})
	}
	if len(patches) == 0 {
		return
	}

	firstPos := patches[0].posStart
	tailCopy := append([]byte(nil), buf[firstPos:]...)
	b.retained.Truncate(firstPos)
	cursor := firstPos
	for _, pt := range patches {
		if pt.posStart > cursor {
			b.retained.Write(tailCopy[cursor-firstPos : pt.posStart-firstPos])
		}
		b.retained.WriteString("[REDACTED]")
		cursor = pt.posEnd
	}
	if cursor < len(buf) {
		b.retained.Write(tailCopy[cursor-firstPos:])
	}

	shiftStartPos := func(oldPos int) int {
		s := 0
		for _, pt := range patches {
			if oldPos > pt.posStart {
				s += pt.delta
			}
		}
		return oldPos + s
	}
	shiftEndPos := func(oldPos int) int {
		s := 0
		for _, pt := range patches {
			if oldPos >= pt.posEnd {
				s += pt.delta
			}
		}
		return oldPos + s
	}

	for i := patches[0].metaIdx; i < len(b.retainedMeta); i++ {
		b.retainedMeta[i].cleanStart = int32(shiftStartPos(int(b.retainedMeta[i].cleanStart)))
		b.retainedMeta[i].cleanEnd = int32(shiftEndPos(int(b.retainedMeta[i].cleanEnd)))
	}
	for i := len(b.quoteBarriers) - 1; i >= 0; i-- {
		if b.quoteBarriers[i].pos < firstPos {
			break
		}
		b.quoteBarriers[i].pos = shiftEndPos(b.quoteBarriers[i].pos)
	}
	for i := len(b.omittedMarkers) - 1; i >= 0; i-- {
		if b.omittedMarkers[i].end < firstPos {
			break
		}
		b.omittedMarkers[i].start = shiftStartPos(b.omittedMarkers[i].start)
		b.omittedMarkers[i].end = shiftEndPos(b.omittedMarkers[i].end)
	}
	firstRaw := len(b.rawLines)
	minID := patches[0].metaID
	for firstRaw > 0 {
		r := b.rawLines[firstRaw-1]
		if r.cleanEnd <= firstPos && r.metaMaxID < minID {
			break
		}
		firstRaw--
	}
	for i := firstRaw; i < len(b.rawLines); i++ {
		r := &b.rawLines[i]
		if !r.suppress && !r.collapsedIntoNext {
			for _, pt := range patches {
				if r.metaMinID <= pt.metaID && pt.metaID <= r.metaMaxID {
					cleanNoCRLen := len(r.cleanLine)
					if cleanNoCRLen > 0 && r.cleanLine[cleanNoCRLen-1] == '\r' {
						cleanNoCRLen--
					}
					if cleanNoCRLen >= pt.tokLen && r.cleanLine[cleanNoCRLen-pt.tokLen:cleanNoCRLen] == pt.token {
						tokStart := cleanNoCRLen - pt.tokLen
						r.cleanLine = r.cleanLine[:tokStart] + "[REDACTED]" + r.cleanLine[cleanNoCRLen:]
						for bi := range r.quoteBarriersRel {
							if r.quoteBarriersRel[bi].pos >= cleanNoCRLen {
								r.quoteBarriersRel[bi].pos += pt.delta
							} else if r.quoteBarriersRel[bi].pos > tokStart {
								r.quoteBarriersRel[bi].pos = tokStart + len("[REDACTED]")
							}
						}
					}
					rawNoCRLen := len(r.rawLine)
					if rawNoCRLen > 0 && r.rawLine[rawNoCRLen-1] == '\r' {
						rawNoCRLen--
					}
					if rawNoCRLen >= pt.tokLen && r.rawLine[rawNoCRLen-pt.tokLen:rawNoCRLen] == pt.token {
						r.resolvedShortFoldStart = rawNoCRLen - pt.tokLen
						r.resolvedShortFoldEnd = rawNoCRLen
					}
					r.deferShortFoldTok = ""
					break
				}
			}
		}
		r.cleanStart = shiftStartPos(r.cleanStart)
		r.cleanEnd = shiftEndPos(r.cleanEnd)
	}
}

func (b *boundedDiagBuffer) tryMaterializeCompletedLineLocked(
	line, rawPending, clean string,
	curLineMetaID int32,
	entryInPEM, entryBearer, entryFold bool,
	entryFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	entryQuote diagOpenQuoteKind,
	entryLogfmt bool,
	nextQuotedSecret diagOpenQuoteKind,
	nextPendingFold bool,
	continuedPrevFold bool,
	deferTok string,
	evictHysteresis int,
) bool {
	if b.truncated || len(b.multilineSecrets) == 0 || !b.canLineCompleteMultilineSecretLocked(line) {
		return false
	}
	segID := b.curSegID
	segStart := 0
	segEntryInLogfmt := false
	if segID > 0 && segID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[segID-1].end
		mPrev := b.omittedMarkers[segID-1]
		segEntryInLogfmt = mPrev.exitLogfmt || mPrev.exitQuote == diagOpenQuoteEscapedLogfmt
	}
	segEnd := b.retained.Len()
	if segEnd <= segStart {
		return false
	}
	curStart := len(b.rawLines)
	for curStart > 0 && b.rawLines[curStart-1].segID == segID {
		curStart--
	}
	curSegRawLines := b.rawLines[curStart:]
	if len(curSegRawLines) == 0 {
		return false
	}
	outStr, rebuiltPending, pendingHandled, pendingCrossed, rebuiltBarriers, rebuiltMeta, lastMatchedSegIdx, rebuiltLineMetaIdx, pendingMeta := sanitizeSegmentWithMultilineRecoveryFullWithExplicitBearer(
		b.retained.String(),
		segStart,
		segEnd,
		curSegRawLines,
		segEntryInLogfmt,
		true, rawPending, clean, entryInPEM, entryBearer, entryFold, entryFoldMin, entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray, entryQuote, entryLogfmt, false,
		b.quoteBarriers,
		b.retainedMeta,
		b.preparedSecrets,
		b.multilineSecrets,
		b.redactedExporterForms,
	)
	if !pendingHandled || len(rebuiltLineMetaIdx) == 0 {
		return false
	}
	if rebuiltPending != "" {
		hasTrailingCR := strings.HasSuffix(rebuiltPending, "\r")
		rebuiltPendingTrim := strings.TrimSuffix(rebuiltPending, "\r")
		pendingExplicitQuote := entryQuote
		pendingAuthArr := entryExplicitAuthArray
		if pendingCrossed {
			pendingExplicitQuote = diagOpenQuoteNone
			pendingAuthArr = pendingAuthArrayState{}
		}
		if remSpans := collectPendingExplicitBearerSpansWithAuthArray(
			rebuiltPendingTrim,
			false,
			entryBearer && !pendingCrossed,
			entryExplicitBearer && !pendingCrossed,
			entryExplicitAuthHeaderOnly && !pendingCrossed,
			pendingAuthArr,
			pendingExplicitQuote,
		); len(remSpans) > 0 {
			rebuiltPending = applyDiagRedactionSpans(rebuiltPendingTrim, remSpans)
			if hasTrailingCR {
				rebuiltPending += "\r"
			}
		}
	}

	var newLineClean string
	var newLineStart, newLineEnd int
	var newSegText string
	var collapsedLinePrefix string
	collapsedTail := pendingCrossed && strings.HasSuffix(outStr, "[REDACTED]\n") && strings.HasPrefix(rebuiltPending, "[REDACTED]")
	if collapsedTail {
		newLineClean = "[REDACTED]" + rebuiltPending[len("[REDACTED]"):]
		prefixOut := outStr[:len(outStr)-len("[REDACTED]\n")]
		newLineStart = segStart + len(prefixOut)
		newSegText = prefixOut + newLineClean + "\n"
		newLineEnd = segStart + len(newSegText)
		if nl := strings.LastIndexByte(prefixOut, '\n'); nl >= 0 {
			collapsedLinePrefix = prefixOut[nl+1:]
		} else {
			collapsedLinePrefix = prefixOut
		}
	} else {
		newLineClean = rebuiltPending
		newLineStart = segStart + len(outStr)
		newSegText = outStr + rebuiltPending + "\n"
		newLineEnd = segStart + len(newSegText)
	}

	b.retained.Truncate(segStart)
	b.retained.WriteString(newSegText)

	var nextBarriers []diagQuoteBarrier
	for _, br := range b.quoteBarriers {
		if br.pos <= segStart {
			nextBarriers = append(nextBarriers, br)
		}
	}
	for _, relBr := range rebuiltBarriers {
		absBr := diagQuoteBarrier{
			pos:               min(segStart+relBr.pos, newLineEnd),
			enterLogfmtKnown:  relBr.enterLogfmtKnown,
			enterLogfmtQuoted: relBr.enterLogfmtQuoted,
		}
		if absBr.pos > segStart {
			nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, absBr)
		}
	}
	barrierAfter := false
	barrierKnown := false
	barrierEnterLogfmt := false
	effLine, effPEMOff, effPEMExited := effectiveNonPEMDiagLine(line, entryInPEM)
	needBarrierFromLine := entryQuote != diagOpenQuoteNone && !b.inPEMKeyBlock && effPEMExited && !isFreshDiagStructuredRecordLine(effLine)
	closedInClean := false
	if needBarrierFromLine && nextQuotedSecret == diagOpenQuoteNone && !pendingMeta.extraClosedPendQuote {
		if entryQuote.isEscaped() {
			closedInClean = findClosingJSONEscapedQuote(newLineClean) >= 0 || findEscapedQuoteOuterCloseFallback(newLineClean, entryQuote == diagOpenQuoteEscapedLogfmt) >= 0
		} else {
			closedInClean = findClosingDoubleQuoteOnLine(newLineClean) >= 0
		}
	}
	lineClosedBarrierNeeded := needBarrierFromLine && (pendingMeta.extraClosedPendQuote || (nextQuotedSecret == diagOpenQuoteNone && !closedInClean))
	alreadyUnknownAtOutEOF := segEndsUnknownAtEOF(outStr, rebuiltBarriers)
	outEndUnknown := !collapsedTail && (alreadyUnknownAtOutEOF || (pendingMeta.prevBarrier && !pendingMeta.prevBarrierKnown))
	emitCollapsedMidBarrier := func() {
		known := !alreadyUnknownAtOutEOF && !outEndUnknown && !b.inPEMKeyBlock && effPEMExited && !isFreshDiagStructuredRecordLine(effLine) && (!pendingMeta.prevBarrier || pendingMeta.prevBarrierKnown) && pendingMeta.extraStartZeroEnd > 0
		atLogfmt := false
		if known {
			effEnd := max(0, pendingMeta.extraStartZeroEnd-effPEMOff)
			prefixEnd := min(len(effLine), effEnd)
			atLogfmt = computeLineExitLogfmtQuoted(effLine[:prefixEnd], entryLogfmt || entryQuote == diagOpenQuoteEscapedLogfmt)
		}
		collapsePos := newLineStart + len("[REDACTED]")
		if collapsePos > segStart && collapsePos < newLineEnd {
			nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
				pos:               collapsePos,
				enterLogfmtKnown:  known,
				enterLogfmtQuoted: atLogfmt,
			})
		}
	}
	emittedMid := false
	if strings.HasPrefix(newLineClean, "[REDACTED]") && len(newLineClean) > len("[REDACTED]") &&
		(pendingMeta.prevBarrier || lineClosedBarrierNeeded) &&
		(collapsedTail || pendingMeta.extraStartZeroEnd > 0) {
		emitCollapsedMidBarrier()
		emittedMid = true
	}
	emittedStart := false
	emitNewLineStartBarrier := func() {
		if newLineStart > segStart && !alreadyUnknownAtOutEOF && !collapsedTail {
			nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
				pos:               newLineStart,
				enterLogfmtKnown:  pendingMeta.prevBarrierFromAfter && pendingMeta.prevBarrierKnown,
				enterLogfmtQuoted: pendingMeta.prevBarrierLogfmt,
			})
			emittedStart = true
		}
	}
	if !emittedMid && pendingMeta.prevBarrier {
		if !strings.HasPrefix(newLineClean, "[REDACTED]") {
			emitNewLineStartBarrier()
		} else if nextQuotedSecret != diagOpenQuoteNone {
			if pendingMeta.extraStartZeroEnd > 0 {
				emitCollapsedMidBarrier()
				emittedStart = true
			} else {
				emitNewLineStartBarrier()
			}
		}
	}
	prevSatisfied := pendingMeta.prevBarrier && !emittedStart && (collapsedTail || !isFreshDiagStructuredRecordLine(effLine))
	needEOLBarrier := !emittedMid && nextQuotedSecret == diagOpenQuoteNone &&
		((collapsedTail && (prevSatisfied || lineClosedBarrierNeeded)) ||
			(!collapsedTail && (prevSatisfied || (needBarrierFromLine && !closedInClean))))
	if needEOLBarrier && (len(nextBarriers) == 0 || newLineEnd > nextBarriers[len(nextBarriers)-1].pos) {
		barrierKnown = !alreadyUnknownAtOutEOF && !outEndUnknown && !b.inPEMKeyBlock && effPEMExited && !isFreshDiagStructuredRecordLine(effLine) && (!pendingMeta.prevBarrier || pendingMeta.prevBarrierKnown)
		if barrierKnown {
			barrierEnterLogfmt = computeLineExitLogfmtQuoted(effLine, entryLogfmt || entryQuote == diagOpenQuoteEscapedLogfmt)
		}
		nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
			pos:               newLineEnd,
			enterLogfmtKnown:  barrierKnown,
			enterLogfmtQuoted: barrierEnterLogfmt,
		})
		barrierAfter = true
	}
	b.quoteBarriers = nextBarriers

	var nextMeta []diagRetainedLineMeta
	for _, m := range b.retainedMeta {
		if int(m.cleanEnd) <= segStart {
			nextMeta = append(nextMeta, m)
		}
	}
	origRebuiltMeta := slices.Clone(rebuiltMeta)
	newEntryMinID := curLineMetaID
	if collapsedTail && len(rebuiltMeta) > 0 {
		last := &rebuiltMeta[len(rebuiltMeta)-1]
		last.cleanEnd = int32(newLineEnd)
		last.exitQuote = nextQuotedSecret
		last.collapsedPrefixLen = int32(len(collapsedLinePrefix))
		if last.minID == 0 || curLineMetaID < last.minID {
			last.minID = curLineMetaID
		}
		if curLineMetaID > last.maxID {
			last.maxID = curLineMetaID
		}
		newEntryMinID = last.minID
		nextMeta = append(nextMeta, rebuiltMeta...)
	} else {
		prevKnown, prevQuoted := false, false
		if newLineStart == segStart {
			if segStart == 0 {
				prevKnown = true
			}
		} else if len(rebuiltMeta) > 0 {
			pm := rebuiltMeta[len(rebuiltMeta)-1]
			if int(pm.cleanEnd) == newLineStart {
				prevKnown = pm.exitLogfmtKnown
				prevQuoted = pm.exitLogfmt
			}
		}
		hasBarrierForNewLine := false
		for _, br := range nextBarriers {
			if br.pos >= newLineStart {
				hasBarrierForNewLine = true
				break
			}
		}
		newExitKnown, newExitLogfmt := false, false
		if prevKnown && !entryInPEM && !b.inPEMKeyBlock &&
			entryQuote == diagOpenQuoteNone && nextQuotedSecret == diagOpenQuoteNone &&
			!barrierAfter && !hasBarrierForNewLine &&
			newLineClean == line && !strings.Contains(newLineClean, "[REDACTED") {
			newExitKnown = true
			newExitLogfmt = stepLogfmtQuotedSlice(newLineClean, prevQuoted, true)
		}
		nextMeta = append(nextMeta, rebuiltMeta...)
		nextMeta = append(nextMeta, diagRetainedLineMeta{
			cleanStart:      int32(newLineStart),
			cleanEnd:        int32(newLineEnd),
			minID:           curLineMetaID,
			maxID:           curLineMetaID,
			inPEM:           entryInPEM,
			pendQuote:       entryQuote,
			exitQuote:       nextQuotedSecret,
			exitLogfmtKnown: newExitKnown,
			exitLogfmt:      newExitLogfmt,
		})
	}
	b.retainedMeta = nextMeta

	if len(rebuiltLineMetaIdx) == 0 || len(rebuiltMeta) == 0 {
		b.captureSafePrefixesBeforeRawDropLocked(curSegRawLines)
		for j := range curSegRawLines {
			b.rawBytes -= len(curSegRawLines[j].rawWithNL)
			curSegRawLines[j] = diagRawLineEntry{}
		}
		b.rawLines = b.rawLines[:curStart]
	} else {
		prefixCount := max(0, len(rebuiltLineMetaIdx)-len(curSegRawLines))
		lastLineForMeta := make([]int, len(rebuiltMeta))
		for i := range lastLineForMeta {
			lastLineForMeta[i] = -1
		}
		for allIdx, mIdx := range rebuiltLineMetaIdx {
			if mIdx >= 0 && mIdx < len(lastLineForMeta) {
				lastLineForMeta[mIdx] = allIdx
			}
		}
		for j := range curSegRawLines {
			allIdx := prefixCount + j
			if j < len(pendingMeta.segLineAllIdx) {
				allIdx = pendingMeta.segLineAllIdx[j]
			}
			mIdx := -1
			if allIdx < len(rebuiltLineMetaIdx) {
				mIdx = rebuiltLineMetaIdx[allIdx]
			}
			if j <= lastMatchedSegIdx || collapsedTail {
				b.captureSafePrefixesBeforeRawDropLocked(curSegRawLines[j : j+1])
				curSegRawLines[j].overlapPreserved = true
				curSegRawLines[j].trimmedTail = false
			}
			if mIdx < 0 || mIdx >= len(rebuiltMeta) {
				if curSegRawLines[j].overlapPreserved {
					curSegRawLines[j].quoteBarriersRel = nil
					curSegRawLines[j].quoteBarrierAfter = false
					curSegRawLines[j].quoteBarrierKnown = false
					curSegRawLines[j].quoteBarrierLogfmt = false
				}
				curSegRawLines[j].suppress = true
				curSegRawLines[j].collapsedIntoNext = false
				curSegRawLines[j].collapsedPrefixLen = 0
				curSegRawLines[j].collapsedPrefixContrib = false
				curSegRawLines[j].collapsedAppliedSpans = nil
				curSegRawLines[j].collapsedAppliedCross = false
				anchor := suppressedAnchorOffsetInRebuilt(segStart, segStart+len(outStr), allIdx, rebuiltLineMetaIdx, origRebuiltMeta)
				curSegRawLines[j].cleanLine = ""
				curSegRawLines[j].cleanStart = anchor
				curSegRawLines[j].cleanEnd = anchor
				continue
			}
			rm := rebuiltMeta[mIdx]
			curSegRawLines[j].suppress = false
			curSegRawLines[j].metaMinID = rm.minID
			curSegRawLines[j].metaMaxID = rm.maxID
			isCollapsed := (collapsedTail && mIdx == len(rebuiltMeta)-1) || lastLineForMeta[mIdx] != allIdx
			if isCollapsed {
				if curSegRawLines[j].overlapPreserved {
					curSegRawLines[j].quoteBarriersRel = nil
					curSegRawLines[j].quoteBarrierAfter = false
					curSegRawLines[j].quoteBarrierKnown = false
					curSegRawLines[j].quoteBarrierLogfmt = false
				}
				if !curSegRawLines[j].collapsedIntoNext {
					if allIdx < len(pendingMeta.collapsedAppliedSpans) {
						curSegRawLines[j].collapsedAppliedSpans = pendingMeta.collapsedAppliedSpans[allIdx]
					}
					curSegRawLines[j].collapsedAppliedCross = allIdx < len(pendingMeta.collapsedAppliedCross) && pendingMeta.collapsedAppliedCross[allIdx]
				}
				curSegRawLines[j].collapsedIntoNext = true
				curSegRawLines[j].collapsedPrefixLen = 0
				curSegRawLines[j].collapsedPrefixContrib = curSegRawLines[j].collapsedPrefixContrib || (allIdx < len(pendingMeta.collapsedContribs) && pendingMeta.collapsedContribs[allIdx])
				curSegRawLines[j].cleanLine = ""
				curSegRawLines[j].cleanStart = int(rm.cleanStart)
				curSegRawLines[j].cleanEnd = int(rm.cleanStart)
			} else {
				relStart := int(rm.cleanStart) - segStart
				relEnd := int(rm.cleanEnd) - segStart
				var lineStr string
				if relStart >= 0 && relEnd <= len(outStr) && relStart < relEnd {
					lineStr = strings.TrimSuffix(outStr[relStart:relEnd], "\n")
				}
				curSegRawLines[j].collapsedIntoNext = false
				curSegRawLines[j].collapsedPrefixLen = int(rm.collapsedPrefixLen)
				curSegRawLines[j].collapsedPrefixContrib = false
				curSegRawLines[j].collapsedAppliedSpans = nil
				curSegRawLines[j].collapsedAppliedCross = false
				curSegRawLines[j].cleanLine = lineStr
				curSegRawLines[j].cleanStart = int(rm.cleanStart)
				curSegRawLines[j].cleanEnd = int(rm.cleanEnd)
				if curSegRawLines[j].overlapPreserved {
					populateEntryBarriersFromRebuilt(&curSegRawLines[j], segStart, rm, len(lineStr), rebuiltBarriers)
				}
			}
		}
	}

	entryCleanLine := newLineClean
	entryCleanStart := newLineStart
	if collapsedLinePrefix != "" {
		entryCleanLine = collapsedLinePrefix + newLineClean
		entryCleanStart -= len(collapsedLinePrefix)
	}
	var entryQuoteBarriersRel []diagQuoteBarrier
	for _, br := range nextBarriers {
		if br.pos >= entryCleanStart && br.pos < newLineEnd {
			entryQuoteBarriersRel = appendDiagQuoteBarrierRelSorted(entryQuoteBarriersRel, diagQuoteBarrier{
				pos:               br.pos - entryCleanStart,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
			})
		}
	}
	entryRawWithNL := rawPending + "\n"
	keepDeferTok := ""
	entryCleanNoCR := strings.TrimSuffix(entryCleanLine, "\r")
	if deferTok != "" && nextPendingFold && b.retained.Len() <= collectorMaxDiagBytes && len(entryCleanNoCR) >= len(deferTok) && entryCleanNoCR[len(entryCleanNoCR)-len(deferTok):] == deferTok {
		keepDeferTok = deferTok
		b.pendingShortFold = append(b.pendingShortFold, diagPendingShortFoldLine{
			metaID: curLineMetaID,
			token:  deferTok,
		})
	}
	b.appendRawLineLocked(diagRawLineEntry{
		rawLine:                    line,
		rawWithNL:                  entryRawWithNL,
		cleanLine:                  entryCleanLine,
		cleanStart:                 entryCleanStart,
		cleanEnd:                   newLineEnd,
		metaID:                     curLineMetaID,
		metaMinID:                  newEntryMinID,
		metaMaxID:                  curLineMetaID,
		inPEM:                      entryInPEM,
		pendBearer:                 entryBearer,
		pendFold:                   entryFold,
		pendFoldMin:                entryFoldMin,
		continuedShortFold:         continuedPrevFold,
		deferShortFoldTok:          keepDeferTok,
		pendExplicitBearer:         entryExplicitBearer,
		pendExplicitAuthHeaderOnly: entryExplicitAuthHeaderOnly,
		pendExplicitAuthArray:      entryExplicitAuthArray,
		pendQuote:                  entryQuote,
		pendLogfmt:                 entryLogfmt,
		exitQuote:                  nextQuotedSecret,
		suppress:                   false,
		overlapPreserved:           true,
		collapsedPrefixLen:         len(collapsedLinePrefix),
		quoteBarrierAfter:          barrierAfter,
		quoteBarrierKnown:          barrierKnown,
		quoteBarrierLogfmt:         barrierEnterLogfmt,
		quoteBarriersRel:           entryQuoteBarriersRel,
		segID:                      segID,
	})
	b.rawBytes += len(entryRawWithNL)
	b.evictMatchDirty = b.multilineHasRedactedMarker || curStart > 0
	b.evictSafeBytes = 0
	if b.retained.Len() > collectorMaxDiagBytes {
		b.truncateRetainedOverflowLocked()
	} else if b.rawBytes > collectorMaxDiagBytes+evictHysteresis {
		b.evictOverflowRawLinesLocked()
	}
	return true
}

func (b *boundedDiagBuffer) evictOverflowRawLinesLocked() {
	const evictMultilineScanStride = 4096
	for b.rawBytes > collectorMaxDiagBytes && len(b.rawLines) > 0 {
		ent0 := b.rawLines[0]
		if len(b.multilineSecrets) > 0 && (b.evictMatchDirty || b.multilineHasRedactedMarker) && (b.evictSafeBytes < len(ent0.rawWithNL) || b.multilineHasRedactedMarker) {
			matched, safeBytes, scannedAll := b.evictWindowScanMultilineLocked(ent0.segID, evictMultilineScanStride)
			if matched && b.materializeSegmentBeforeEvictLocked(ent0.segID) {
				b.evictSafeBytes = 0
				b.evictMatchDirty = len(b.rawLines) > 0
				continue
			}
			b.evictSafeBytes = safeBytes
			if !matched && safeBytes == 0 && scannedAll {
				b.evictMatchDirty = false
			}
		}
		b.captureSafePrefixesBeforeRawDropLocked(b.rawLines[:1])
		ent0Len := len(b.rawLines[0].rawWithNL)
		need := b.rawBytes - collectorMaxDiagBytes
		// Normalize-lower-bound check: rawLine is split at '\n' (no interior "\r\n"), so each
		// trailing line loses at most 1 '\r' byte upon CRLF normalization. When dirty/redacted-marker
		// tracking is clear and remaining buffer bytes already exceed maxMultilineSecretLen, pop whole.
		normAfterLowerBound := (b.rawBytes - ent0Len) - max(0, len(b.rawLines)-1)
		needSafeTailTrim := b.evictMatchDirty || b.multilineHasRedactedMarker || normAfterLowerBound < b.maxMultilineSecretLen
		if len(b.multilineSecrets) > 0 && needSafeTailTrim && b.evictSafeBytes < ent0Len && need > 0 && need <= len(b.rawLines[0].rawLine) {
			trim := need
			if b.evictSafeBytes > 0 && b.evictSafeBytes < ent0Len {
				trim = max(need, min(b.evictSafeBytes, len(b.rawLines[0].rawLine)))
			}
			b.rawLines[0].rawLine = b.rawLines[0].rawLine[trim:]
			b.rawLines[0].rawWithNL = b.rawLines[0].rawWithNL[trim:]
			b.rawLines[0].trimmedTail = true
			b.rawBytes -= trim
			b.evictSafeBytes = max(0, b.evictSafeBytes-trim)
			continue
		}
		popLen := ent0Len
		b.rawBytes -= popLen
		b.evictSafeBytes = max(0, b.evictSafeBytes-popLen)
		b.rawLines[0] = diagRawLineEntry{}
		b.rawLines = b.rawLines[1:]
	}
	if len(b.rawLines) == 0 {
		b.rawLines = nil
		b.rawLinesBacking = nil
		b.evictSafeBytes = 0
		b.evictMatchDirty = false
	}
}

func sanitizeSegmentWithMultilineRecovery(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool) {
	outStr, pendingOut, handled, crossed, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryDetailed(
		retainedRaw,
		segStart, segEnd,
		segLines,
		segEntryInLogfmt,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, pendingQuotedSecret, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
	return outStr, pendingOut, handled, crossed
}

func buildPlainRetainedLineMeta(segStart int, text string) []diagRetainedLineMeta {
	if text == "" {
		return nil
	}
	var out []diagRetainedLineMeta
	for rel := 0; rel < len(text); {
		nl := strings.IndexByte(text[rel:], '\n')
		nextRel := len(text)
		if nl >= 0 {
			nextRel = rel + nl + 1
		}
		out = append(out, diagRetainedLineMeta{
			cleanStart: int32(segStart + rel),
			cleanEnd:   int32(segStart + nextRel),
		})
		rel = nextRel
	}
	return out
}

func computeLineExitLogfmtQuoted(rawLine string, entryInLogfmt bool) bool {
	return stepLogfmtQuotedSlice(rawLine, entryInLogfmt, true)
}

func stepLogfmtQuotedSlice(slice string, entryInLogfmt, atLineStart bool) bool {
	if atLineStart && entryInLogfmt && isFreshDiagStructuredRecordLine(slice) {
		entryInLogfmt = false
	}
	sc := logfmtPrefixScanner{
		pos:      0,
		inQuoted: entryInLogfmt,
	}
	return sc.advanceTo(slice, len(slice))
}

func stepLogfmtQuotedSliceWithValidity(slice string, entryInLogfmt, atLineStart bool) (known, quoted bool) {
	if atLineStart && entryInLogfmt && isFreshDiagStructuredRecordLine(slice) {
		entryInLogfmt = false
	}
	sc := logfmtPrefixScanner{
		pos:      0,
		inQuoted: entryInLogfmt,
	}
	quoted = sc.advanceTo(slice, len(slice))
	return !sc.invalid, quoted
}

func cPrefSpansAlterLogfmtQuoteState(cPref string, spans []diagSpan) bool {
	for _, sp := range spans {
		if sp.start < 0 || sp.end > len(cPref) || sp.start > sp.end {
			return true
		}
		if sp.start > 0 && cPref[sp.start-1] == '\\' {
			return true
		}
		if strings.ContainsAny(cPref[sp.start:sp.end], "\"\\{}=\t\r\n ") {
			return true
		}
	}
	return false
}

func stepLogfmtWithTypedBarriers(text string, barriers []diagQuoteBarrier, entryKnown, entryQuoted bool) (known, quoted bool) {
	curPos := 0
	curKnown := entryKnown
	curQuoted := entryKnown && entryQuoted
	for _, br := range barriers {
		if br.pos < curPos || br.pos > len(text) {
			continue
		}
		if !br.enterLogfmtKnown {
			curKnown = false
			curQuoted = false
			curPos = br.pos
			continue
		}
		curPos = br.pos
		curKnown = true
		curQuoted = br.enterLogfmtQuoted
	}
	if !curKnown {
		return false, false
	}
	return true, stepLogfmtQuotedSlice(text[curPos:], curQuoted, curPos == 0)
}

type diagPendingCollapseMeta struct {
	extraStartZeroEnd     int
	extraClosedPendQuote  bool
	prevBarrier           bool
	prevBarrierKnown      bool
	prevBarrierLogfmt     bool
	prevBarrierFromAfter  bool
	collapsedContribs     []bool
	collapsedAppliedSpans [][]diagSpan
	collapsedAppliedCross []bool
	segLineAllIdx         []int
}

func shiftDiagSpansByOffset(spans []diagSpan, offset int) []diagSpan {
	if offset <= 0 || len(spans) == 0 {
		return spans
	}
	var out []diagSpan
	for _, sp := range spans {
		if sp.end > offset {
			out = append(out, diagSpan{
				start: max(0, sp.start-offset),
				end:   sp.end - offset,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
	}
	return out
}

func effectiveNonPEMDiagLine(line string, entryInPEM bool) (effLine string, offset int, pemExited bool) {
	if !entryInPEM {
		return line, 0, true
	}
	endLoc := reDiagPEMEnd.FindStringIndex(line)
	if endLoc == nil {
		return "", 0, false
	}
	return line[endLoc[1]:], endLoc[1], true
}

func computeEffEntryLogfmtWithFreshRecordCheck(line string, entryInPEM bool, pendQuote diagOpenQuoteKind, pendLogfmt, allowFreshRecord bool) (effEntryLogfmt, isFreshRecord bool) {
	rem := line
	if entryInPEM {
		effLine, _, pemExited := effectiveNonPEMDiagLine(line, true)
		if !pemExited || effLine == "" {
			return pendLogfmt || pendQuote == diagOpenQuoteEscapedLogfmt, false
		}
		rem = effLine
	}
	if allowFreshRecord {
		isFreshRecord = isFreshDiagStructuredRecordLine(rem)
	}
	effEntryLogfmt = !isFreshRecord && (pendLogfmt || pendQuote == diagOpenQuoteEscapedLogfmt)
	return effEntryLogfmt, isFreshRecord
}

func computeEffEntryLogfmt(line string, entryInPEM bool, pendQuote diagOpenQuoteKind, pendLogfmt bool) (effEntryLogfmt, isFreshRecord bool) {
	return computeEffEntryLogfmtWithFreshRecordCheck(line, entryInPEM, pendQuote, pendLogfmt, true)
}

func leadingRedactedMarkerLen(s string) int {
	if strings.HasPrefix(s, "[REDACTED]") {
		return len("[REDACTED]")
	}
	if strings.HasPrefix(s, "[REDACTED_PRIVATE_KEY]") {
		return len("[REDACTED_PRIVATE_KEY]")
	}
	return 0
}

func pendingQuoteClosedInLineKind(rawLine string, pendQuote diagOpenQuoteKind) (closedStart, closedEnd int, viaJSONEscaped, ok bool) {
	if pendQuote == diagOpenQuoteNone {
		return -1, -1, false, false
	}
	if pendQuote.isEscaped() {
		escRel := findClosingJSONEscapedQuote(rawLine)
		bareRel := findEscapedQuoteOuterCloseFallback(rawLine, pendQuote == diagOpenQuoteEscapedLogfmt)
		if escRel >= 0 && (bareRel < 0 || escRel <= bareRel) {
			return escRel, escRel + 2, true, true
		}
		if bareRel >= 0 {
			return bareRel, bareRel + 1, false, true
		}
		return -1, -1, false, false
	}
	if endRel := findClosingDoubleQuoteOnLine(rawLine); endRel >= 0 {
		return endRel, endRel + 1, false, true
	}
	return -1, -1, false, false
}

func pendingQuoteClosedInLine(rawLine string, pendQuote diagOpenQuoteKind) (closedStart, closedEnd int, ok bool) {
	cs, ce, _, ok := pendingQuoteClosedInLineKind(rawLine, pendQuote)
	return cs, ce, ok
}

func stepLogfmtFromPendingQuoteCloseTail(sliceAfterClose string, pendQuote diagOpenQuoteKind, inPendingLogfmt, closedViaEsc bool) bool {
	if !inPendingLogfmt {
		return false
	}
	if pendQuote == diagOpenQuoteEscapedLogfmt && closedViaEsc {
		return stepLogfmtQuotedSlice(sliceAfterClose, true, false)
	}
	sc := logfmtPrefixScanner{
		pos:         0,
		inQuoted:    false,
		expectSpace: true,
	}
	return sc.advanceTo(sliceAfterClose, len(sliceAfterClose))
}

func stepLogfmtAfterLeadRaw(effRaw string, pendQuote diagOpenQuoteKind, entryLogfmt, allowFreshRecord bool, leadRaw, tailGap string) (exitQuoted, ok bool) {
	combined := leadRaw + tailGap
	inPendingLogfmt := entryLogfmt || pendQuote == diagOpenQuoteEscapedLogfmt
	effEntryLogfmt, isFreshRec := computeEffEntryLogfmtWithFreshRecordCheck(effRaw, false, pendQuote, entryLogfmt, allowFreshRecord)
	if pendQuote != diagOpenQuoteNone && !isFreshRec {
		if !inPendingLogfmt {
			return false, true
		}
		closeStart, closeEnd, closedViaEsc, closed := pendingQuoteClosedInLineKind(effRaw, pendQuote)
		if !closed || len(combined) <= closeStart {
			return true, true
		}
		if len(combined) < closeEnd {
			return false, false
		}
		return stepLogfmtFromPendingQuoteCloseTail(
			combined[closeEnd:],
			pendQuote,
			true,
			closedViaEsc,
		), true
	}
	return stepLogfmtQuotedSlice(combined, effEntryLogfmt, allowFreshRecord), true
}

func spansCoverRange(spans []diagSpan, start, end int) bool {
	for _, sp := range spans {
		if sp.start <= start && sp.end >= end {
			return true
		}
	}
	return false
}

func isFreshStructuredRecordAtPos(s string, pos int) bool {
	return pos >= 0 && pos < len(s) && (pos == 0 || s[pos-1] == '\n') && nextLineStartsStructuredRecord(s, pos)
}

func advanceUnknownAcrossStructuredLines(s string, known bool, lineCursor, fromPos, toPos int) (bool, int) {
	if known || toPos <= fromPos {
		return known, lineCursor
	}
	ls := lineCursor
	limit := min(toPos, len(s))
	if ls < fromPos || (ls == fromPos && fromPos > 0 && fromPos <= len(s) && s[fromPos-1] != '\n') {
		switch {
		case fromPos <= 0:
			ls = 0
		case fromPos <= len(s) && s[fromPos-1] == '\n':
			ls = fromPos
		default:
			if fromPos >= limit {
				return false, limit
			}
			nl := strings.IndexByte(s[fromPos:limit], '\n')
			if nl < 0 {
				return false, limit
			}
			ls = fromPos + nl + 1
		}
	}
	for ls < limit {
		if nextLineStartsStructuredRecord(s, ls) {
			return true, ls
		}
		nl := strings.IndexByte(s[ls:limit], '\n')
		if nl < 0 {
			return false, limit
		}
		ls = ls + nl + 1
	}
	return false, ls
}

func reSanitizePendingAfterUnknownEOF(pendingRaw string, preparedSecrets, redactedExporterForms []string) (string, bool) {
	if pendingRaw == "" || nextLineStartsStructuredRecord(pendingRaw, 0) {
		return "", false
	}
	pendSpans := mergeDiagRedactionSpans(collectSegmentSpansWithTypedQuoteBarriers(pendingRaw, []diagQuoteBarrier{{pos: 0, enterLogfmtKnown: false}}, false, preparedSecrets, redactedExporterForms))
	return applyDiagRedactionSpans(pendingRaw, pendSpans), true
}

func collectSingleLineQuoteMutationPositions(seg string, barriers []diagQuoteBarrier, singlePrepared, redactedExporterForms []string) []int {
	if len(seg) == 0 || (len(singlePrepared) == 0 && len(redactedExporterForms) == 0) {
		return nil
	}
	singleSpans := mergeDiagRedactionSpans(append(
		collectLiteralSecretSpans(seg, singlePrepared),
		collectExporterIDSpans(seg, redactedExporterForms)...,
	))
	if len(singleSpans) == 0 {
		return nil
	}
	var candidates []int
	spIdx := 0
	brIdx := 0
	for lStart := 0; lStart < len(seg); {
		nl := strings.IndexByte(seg[lStart:], '\n')
		lEnd := len(seg)
		lEndWithNL := len(seg)
		if nl >= 0 {
			lEnd = lStart + nl
			lEndWithNL = lEnd + 1
		}
		for spIdx < len(singleSpans) && singleSpans[spIdx].end <= lStart {
			spIdx++
		}
		for brIdx < len(barriers) && barriers[brIdx].pos < lStart {
			brIdx++
		}
		var lineBarriers []diagQuoteBarrier
		for b := brIdx; b < len(barriers) && barriers[b].pos < lEnd; b++ {
			lineBarriers = append(lineBarriers, barriers[b])
		}
		var lineSpans []diagSpan
		for j := spIdx; j < len(singleSpans) && singleSpans[j].start < lEnd; j++ {
			sOff := max(0, singleSpans[j].start-lStart)
			eOff := min(lEnd-lStart, singleSpans[j].end-lStart)
			if eOff > sOff {
				lineSpans = append(lineSpans, diagSpan{
					start: sOff,
					end:   eOff,
					kind:  singleSpans[j].kind,
					repl:  singleSpans[j].repl,
				})
			}
		}
		if len(lineSpans) > 0 {
			line := seg[lStart:lEnd]
			checkSlice := func(subStart int, entryInLogfmt, atLineStart bool) bool {
				var subSpans []diagSpan
				for _, sp := range lineSpans {
					if sp.end <= subStart {
						continue
					}
					subSpans = append(subSpans, diagSpan{
						start: max(0, sp.start-subStart),
						end:   sp.end - subStart,
						kind:  sp.kind,
						repl:  sp.repl,
					})
				}
				if len(subSpans) == 0 {
					return false
				}
				subRaw := line[subStart:]
				if cPrefSpansAlterLogfmtQuoteState(subRaw, subSpans) {
					return true
				}
				subClean := strings.TrimSuffix(applyDiagRedactionSpans(subRaw+"\n", subSpans), "\n")
				rawKnown, rawQuoted := stepLogfmtQuotedSliceWithValidity(subRaw, entryInLogfmt, atLineStart)
				cleanKnown, cleanQuoted := stepLogfmtQuotedSliceWithValidity(subClean, entryInLogfmt, atLineStart)
				return rawKnown != cleanKnown || rawQuoted != cleanQuoted
			}
			needsUnknown := checkSlice(0, false, true)
			if !needsUnknown {
				for _, br := range lineBarriers {
					if !br.enterLogfmtKnown {
						continue
					}
					subStart := br.pos - lStart
					if subStart == 0 && !br.enterLogfmtQuoted {
						continue
					}
					if checkSlice(subStart, br.enterLogfmtQuoted, subStart == 0) {
						needsUnknown = true
						break
					}
				}
			}
			if needsUnknown {
				candidates = append(candidates, lEndWithNL)
			}
		}
		lStart = lEndWithNL
	}
	return candidates
}

func mergeDiagQuoteBarriersWithUnknownPositions(seg string, orig []diagQuoteBarrier, downgraded []bool, positions []int, onlyTransitions bool) []diagQuoteBarrier {
	merged := make([]diagQuoteBarrier, 0, len(orig)+len(positions))
	curKnown := true
	prevPos := 0
	lineCursor := 0

	i, k := 0, 0
	for i < len(orig) || k < len(positions) {
		var pos int
		switch {
		case i >= len(orig):
			pos = positions[k]
		case k >= len(positions):
			pos = orig[i].pos
		case orig[i].pos <= positions[k]:
			pos = orig[i].pos
		default:
			pos = positions[k]
		}
		hasOrig := false
		allDowngraded := true
		var origBr diagQuoteBarrier
		for i < len(orig) && orig[i].pos == pos {
			hasOrig = true
			if !downgraded[i] {
				allDowngraded = false
				origBr = orig[i]
			}
			i++
		}
		hasPos := false
		for k < len(positions) && positions[k] == pos {
			hasPos = true
			k++
		}
		if onlyTransitions && pos >= len(seg) {
			continue
		}
		if hasPos {
			curKnown, lineCursor = advanceUnknownAcrossStructuredLines(seg, curKnown, lineCursor, prevPos, pos)
			startsFresh := isFreshStructuredRecordAtPos(seg, pos)
			if startsFresh {
				if hasOrig {
					merged = append(merged, diagQuoteBarrier{
						pos:               pos,
						enterLogfmtKnown:  true,
						enterLogfmtQuoted: false,
					})
				}
				curKnown = true
			} else {
				if !onlyTransitions || curKnown || pos == 0 {
					merged = append(merged, diagQuoteBarrier{
						pos:               pos,
						enterLogfmtKnown:  false,
						enterLogfmtQuoted: false,
					})
				}
				curKnown = false
			}
			prevPos = pos
			continue
		}
		if hasOrig && !allDowngraded {
			curKnown, lineCursor = advanceUnknownAcrossStructuredLines(seg, curKnown, lineCursor, prevPos, pos)
			if !curKnown {
				switch {
				case isFreshStructuredRecordAtPos(seg, pos):
					merged = append(merged, diagQuoteBarrier{
						pos:               pos,
						enterLogfmtKnown:  true,
						enterLogfmtQuoted: false,
					})
					curKnown = true
				case origBr.enterLogfmtKnown || origBr.untypedInherit:
					prevPos = pos
					continue
				default:
					if !onlyTransitions || pos == 0 {
						merged = append(merged, origBr)
					}
					curKnown = false
				}
				prevPos = pos
				continue
			}
			merged = append(merged, origBr)
			if origBr.enterLogfmtKnown || origBr.untypedInherit {
				curKnown = true
			} else {
				curKnown = false
			}
			prevPos = pos
		}
	}
	return merged
}

func sortAndDedupePositiveInts(vals []int) []int {
	if len(vals) <= 1 {
		return vals
	}
	slices.Sort(vals)
	out := vals[:1]
	for _, v := range vals[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}

func segEndsUnknownAtEOF(outStr string, barriers []diagQuoteBarrier) bool {
	if len(barriers) == 0 {
		return false
	}
	last := barriers[len(barriers)-1]
	if last.enterLogfmtKnown || last.untypedInherit || last.pos > len(outStr) {
		return false
	}
	ls := last.pos
	if ls > 0 && outStr[ls-1] != '\n' {
		nl := strings.IndexByte(outStr[ls:], '\n')
		if nl < 0 {
			return true
		}
		ls = ls + nl + 1
	}
	for ls < len(outStr) {
		if nextLineStartsStructuredRecord(outStr, ls) {
			return false
		}
		nl := strings.IndexByte(outStr[ls:], '\n')
		if nl < 0 {
			break
		}
		ls = ls + nl + 1
	}
	return true
}

func injectSingleLineQuoteSecretUnknownBarriers(seg string, barriers []diagQuoteBarrier, entryInLogfmtQuoted bool, preparedSecrets, singlePrepared, redactedExporterForms []string) []diagQuoteBarrier {
	rawCandidates := collectSingleLineQuoteMutationPositions(seg, barriers, singlePrepared, redactedExporterForms)
	if len(rawCandidates) == 0 {
		return barriers
	}
	curPositions := slices.Clone(rawCandidates)
	downgradedOrig := make([]bool, len(barriers))
	j := 0
	for _, cand := range rawCandidates {
		for j < len(barriers) && barriers[j].pos < cand {
			j++
		}
		for j < len(barriers) && barriers[j].pos == cand {
			downgradedOrig[j] = true
			j++
		}
	}

	resolveAgainstSpans := func(baseSpans []diagSpan) (bool, []int) {
		changed := false
		spIdx := 0
		nextPositions := make([]int, 0, len(curPositions))
		for _, p := range curPositions {
			for spIdx < len(baseSpans) && baseSpans[spIdx].end <= p {
				spIdx++
			}
			newP := p
			probe := spIdx
			for probe < len(baseSpans) && baseSpans[probe].start < newP && newP < baseSpans[probe].end {
				newP = baseSpans[probe].end
				changed = true
				for probe < len(baseSpans) && baseSpans[probe].end <= newP {
					probe++
				}
			}
			if newP != p && newP > 0 && newP < len(seg) {
				closingLineEnd := len(seg)
				if seg[newP-1] == '\n' {
					closingLineEnd = newP
				} else if nl := strings.IndexByte(seg[newP:], '\n'); nl >= 0 {
					closingLineEnd = newP + nl + 1
				}
				if closingLineEnd > newP {
					origIdx, _ := slices.BinarySearchFunc(barriers, newP+1, func(item diagQuoteBarrier, target int) int {
						return cmp.Compare(item.pos, target)
					})
					for origIdx < len(barriers) && barriers[origIdx].pos <= closingLineEnd {
						if !downgradedOrig[origIdx] && (barriers[origIdx].enterLogfmtKnown || barriers[origIdx].untypedInherit) {
							downgradedOrig[origIdx] = true
							nextPositions = append(nextPositions, barriers[origIdx].pos)
							changed = true
						}
						origIdx++
					}
				}
			}
			nextPositions = append(nextPositions, newP)
		}
		return changed, sortAndDedupePositiveInts(nextPositions)
	}

	// Pass 0 evaluates unsplit spans from existing barriers so candidates crossing an existing multiline span defer before activation.
	initialBarriers := mergeDiagQuoteBarriersWithUnknownPositions(seg, barriers, downgradedOrig, nil, true)
	initialSpans := mergeDiagRedactionSpans(collectSegmentSpansWithTypedQuoteBarriers(seg, initialBarriers, entryInLogfmtQuoted, preparedSecrets, redactedExporterForms))
	_, curPositions = resolveAgainstSpans(initialSpans)

	// Recompute spans with transition barriers until fixed point so earlier unknown barriers that widen downstream spans defer later candidates.
	maxPasses := len(curPositions) + len(barriers) + 2
	for pass := 0; pass < maxPasses; pass++ {
		scanBarriers := mergeDiagQuoteBarriersWithUnknownPositions(seg, barriers, downgradedOrig, curPositions, true)
		baseSpans := mergeDiagRedactionSpans(collectSegmentSpansWithTypedQuoteBarriers(seg, scanBarriers, entryInLogfmtQuoted, preparedSecrets, redactedExporterForms))
		changed, nextPositions := resolveAgainstSpans(baseSpans)
		curPositions = nextPositions
		if !changed {
			break
		}
	}

	return mergeDiagQuoteBarriersWithUnknownPositions(seg, barriers, downgradedOrig, curPositions, false)
}

func sanitizeSegmentWithMultilineRecoveryDetailed(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int) {
	return sanitizeSegmentWithMultilineRecoveryDetailedWithExplicitBearer(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, 0, false, false, pendingAuthArrayState{}, pendingQuotedSecret, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
}

func sanitizeSegmentWithMultilineRecoveryDetailedWithExplicitBearer(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	pendingExplicitBearer bool,
	pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int) {
	cleanSeg, rebuiltPending, pendingHandled, pendingCrossesFromRetained, outBarriers, outMeta, lastMatchedSegLineIdx, lineMetaIdx, _ = sanitizeSegmentWithMultilineRecoveryFullWithExplicitBearer(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, pendingBearerFoldMin, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray, pendingQuotedSecret, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
	return
}

func sanitizeSegmentWithMultilineRecoveryFull(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int, pendingMeta diagPendingCollapseMeta) {
	return sanitizeSegmentWithMultilineRecoveryFullWithExplicitBearer(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, 0, false, false, pendingAuthArrayState{}, pendingQuotedSecret, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
}

func sanitizeSegmentWithMultilineRecoveryFullWithExplicitBearer(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	pendingExplicitBearer bool,
	pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int, pendingMeta diagPendingCollapseMeta) {
	fallback := func() (string, string, bool, bool, []diagQuoteBarrier, []diagRetainedLineMeta, int, []int, diagPendingCollapseMeta) {
		if segEnd <= segStart {
			return "", pendingClean, false, false, nil, nil, -1, nil, diagPendingCollapseMeta{}
		}
		seg := retainedRaw[segStart:segEnd]
		relBarriers := extractRelativeDiagQuoteBarriers(quoteBarriers, segStart, segEnd)
		singlePrepared := extractSingleLinePreparedSecrets(preparedSecrets)
		relBarriers = injectSingleLineQuoteSecretUnknownBarriers(seg, relBarriers, segEntryInLogfmt, preparedSecrets, singlePrepared, redactedExporterForms)
		var segMeta []diagRetainedLineMeta
		for _, m := range retainedMeta {
			if int(m.cleanStart) >= segStart && int(m.cleanEnd) <= segEnd {
				segMeta = append(segMeta, m)
			} else if int(m.cleanStart) >= segEnd {
				break
			}
		}
		var outStr string
		var mappedBarriers []diagQuoteBarrier
		var outSegMeta []diagRetainedLineMeta
		if len(segMeta) > 0 {
			inIdx := make([]int, len(segMeta))
			for i := range inIdx {
				inIdx[i] = i
			}
			outStr, mappedBarriers, outSegMeta, _ = sanitizeRetainedSegmentWithTypedQuoteBarriersAndMeta(
				seg,
				relBarriers,
				segStart,
				segMeta,
				inIdx,
				segEntryInLogfmt,
				preparedSecrets,
				redactedExporterForms,
			)
		} else {
			outStr, mappedBarriers = sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(
				seg,
				relBarriers,
				segEntryInLogfmt,
				preparedSecrets,
				redactedExporterForms,
			)
			outSegMeta = buildPlainRetainedLineMeta(segStart, outStr)
		}
		outPending := pendingClean
		pendHandled := false
		var pendMeta diagPendingCollapseMeta
		if hasPending && segEndsUnknownAtEOF(outStr, mappedBarriers) {
			pendMeta.prevBarrier = true
			pendMeta.prevBarrierKnown = false
			if !pendingInPEM && !pendingSuppress && !pendingBearer && !pendingBearerFold &&
				pendingQuotedSecret == diagOpenQuoteNone {
				if sanPending, ok := reSanitizePendingAfterUnknownEOF(pendingRaw, preparedSecrets, redactedExporterForms); ok {
					outPending = sanPending
					pendHandled = true
				}
			}
		}
		return outStr, outPending, pendHandled, false, mappedBarriers, outSegMeta, -1, nil, pendMeta
	}

	singlePreparedSecrets := extractSingleLinePreparedSecrets(preparedSecrets)
	hasCPrefSecret := func(cPref string) bool {
		if cPref == "" {
			return false
		}
		return len(collectLiteralSecretSpans(cPref, singlePreparedSecrets)) > 0 ||
			len(collectExporterIDSpans(cPref, redactedExporterForms)) > 0
	}
	segHasCPrefSecret := false
	for _, ent := range segLines {
		if !ent.suppress && !ent.collapsedIntoNext && !ent.fromRetained &&
			ent.collapsedPrefixLen > 0 && ent.collapsedPrefixLen <= len(ent.cleanLine) &&
			hasCPrefSecret(ent.cleanLine[:ent.collapsedPrefixLen]) {
			segHasCPrefSecret = true
			break
		}
	}

	firstCleanStart := segEnd
	if len(segLines) > 0 && segLines[0].cleanStart >= segStart && segLines[0].cleanStart <= segEnd {
		firstCleanStart = segLines[0].cleanStart
	}
	if (len(multilineSecrets) == 0 && !segHasCPrefSecret) || (len(segLines) == 0 && (!hasPending || firstCleanStart <= segStart)) {
		return fallback()
	}

	hasTrackedCleanLayout := false
	if len(segLines) > 0 {
		hasTrackedCleanLayout = true
		layoutCursor := firstCleanStart
		for _, ent := range segLines {
			if ent.suppress || ent.collapsedIntoNext {
				if ent.cleanStart < segStart || ent.cleanStart > segEnd {
					hasTrackedCleanLayout = false
					break
				}
				continue
			}
			if ent.cleanStart < layoutCursor || ent.cleanEnd <= ent.cleanStart || ent.cleanEnd > segEnd {
				hasTrackedCleanLayout = false
				break
			}
			layoutCursor = ent.cleanEnd
		}
	}

	var allLines []diagRawLineEntry
	var segIdxForAllLine []int
	segLineAllIdx := make([]int, len(segLines))
	qbIdx := 0
	for qbIdx < len(quoteBarriers) && quoteBarriers[qbIdx].pos <= segStart {
		qbIdx++
	}
	rmIdx := 0
	for rmIdx < len(retainedMeta) && int(retainedMeta[rmIdx].cleanStart) < segStart {
		rmIdx++
	}
	appendRetainedGapLines := func(gapStart, gapEnd int) {
		if gapStart >= gapEnd || gapStart < segStart || gapEnd > segEnd {
			return
		}
		gapRaw := retainedRaw[gapStart:gapEnd]
		for rel := 0; rel < len(gapRaw); {
			nl := strings.IndexByte(gapRaw[rel:], '\n')
			lineEndRel := len(gapRaw)
			nextRel := len(gapRaw)
			if nl >= 0 {
				lineEndRel = rel + nl
				nextRel = lineEndRel + 1
			}
			absStart := gapStart + rel
			absEnd := gapStart + nextRel
			barrierAfter := false
			barrierKnown := false
			barrierLogfmt := false
			var lineBarriersRel []diagQuoteBarrier
			for qbIdx < len(quoteBarriers) && quoteBarriers[qbIdx].pos <= absStart {
				qbIdx++
			}
			for qbIdx < len(quoteBarriers) && quoteBarriers[qbIdx].pos <= absEnd {
				br := quoteBarriers[qbIdx]
				if br.pos > absStart && br.pos < absEnd {
					lineBarriersRel = append(lineBarriersRel, diagQuoteBarrier{
						pos:               br.pos - absStart,
						enterLogfmtKnown:  br.enterLogfmtKnown,
						enterLogfmtQuoted: br.enterLogfmtQuoted,
					})
				} else if br.pos == absEnd && (br.pos < segEnd || hasPending) {
					barrierAfter = true
					barrierKnown = br.enterLogfmtKnown
					barrierLogfmt = br.enterLogfmtQuoted
				}
				qbIdx++
			}
			var lineInPEM, lineExitLogfmtKnown, lineExitLogfmt bool
			var linePendQuote, lineExitQuote diagOpenQuoteKind
			var lineMinID, lineMaxID int32
			for rmIdx < len(retainedMeta) && int(retainedMeta[rmIdx].cleanStart) < absStart {
				rmIdx++
			}
			pLine := gapRaw[rel:lineEndRel]
			if rmIdx < len(retainedMeta) && int(retainedMeta[rmIdx].cleanStart) == absStart && int(retainedMeta[rmIdx].cleanEnd) == absEnd {
				lineInPEM = retainedMeta[rmIdx].inPEM
				linePendQuote = retainedMeta[rmIdx].pendQuote
				lineExitQuote = retainedMeta[rmIdx].exitQuote
				lineMinID = retainedMeta[rmIdx].minID
				lineMaxID = retainedMeta[rmIdx].maxID
				if !lineInPEM && linePendQuote == diagOpenQuoteNone && lineExitQuote == diagOpenQuoteNone &&
					!barrierAfter && len(lineBarriersRel) == 0 && !strings.Contains(pLine, "[REDACTED") {
					lineExitLogfmtKnown = retainedMeta[rmIdx].exitLogfmtKnown
					lineExitLogfmt = lineExitLogfmtKnown && retainedMeta[rmIdx].exitLogfmt
				}
				rmIdx++
			}
			segIdxForAllLine = append(segIdxForAllLine, -1)
			allLines = append(allLines, diagRawLineEntry{
				rawLine:            pLine,
				cleanLine:          pLine,
				metaMinID:          lineMinID,
				metaMaxID:          lineMaxID,
				inPEM:              lineInPEM,
				pendQuote:          linePendQuote,
				exitQuote:          lineExitQuote,
				quoteBarrierAfter:  barrierAfter,
				quoteBarrierKnown:  barrierKnown,
				quoteBarrierLogfmt: barrierLogfmt,
				quoteBarriersRel:   lineBarriersRel,
				fromRetained:       true,
				exitLogfmtKnown:    lineExitLogfmtKnown,
				exitLogfmt:         lineExitLogfmt,
			})
			rel = nextRel
		}
	}
	if firstCleanStart > segStart {
		appendRetainedGapLines(segStart, firstCleanStart)
	}
	if hasTrackedCleanLayout {
		cleanCursor := firstCleanStart
		for j, ent := range segLines {
			if ent.cleanStart > cleanCursor && ent.cleanStart <= segEnd {
				appendRetainedGapLines(cleanCursor, ent.cleanStart)
				cleanCursor = ent.cleanStart
			}
			segLineAllIdx[j] = len(allLines)
			segIdxForAllLine = append(segIdxForAllLine, j)
			allLines = append(allLines, ent)
			if !ent.suppress && !ent.collapsedIntoNext && ent.cleanEnd > cleanCursor && ent.cleanEnd <= segEnd {
				cleanCursor = ent.cleanEnd
			}
		}
		if cleanCursor < segEnd {
			appendRetainedGapLines(cleanCursor, segEnd)
		}
	} else {
		for j, ent := range segLines {
			segLineAllIdx[j] = len(allLines)
			segIdxForAllLine = append(segIdxForAllLine, j)
			allLines = append(allLines, ent)
		}
	}
	retainedCount := len(allLines)
	if hasPending {
		pendingLine := strings.TrimSuffix(pendingRaw, "\r")
		segIdxForAllLine = append(segIdxForAllLine, -1)
		allLines = append(allLines, diagRawLineEntry{
			rawLine:                    pendingLine,
			rawWithNL:                  pendingRaw,
			cleanLine:                  pendingClean,
			inPEM:                      pendingInPEM,
			pendBearer:                 pendingBearer,
			pendFold:                   pendingBearerFold,
			pendFoldMin:                pendingBearerFoldMin,
			pendExplicitBearer:         pendingExplicitBearer,
			pendExplicitAuthHeaderOnly: pendingExplicitAuthHeaderOnly,
			pendExplicitAuthArray:      pendingExplicitAuthArray,
			pendQuote:                  pendingQuotedSecret,
			pendLogfmt:                 pendingLogfmt,
			suppress:                   pendingSuppress,
		})
	}
	var normBuf strings.Builder
	lineStarts := make([]int, len(allLines))
	lineEnds := make([]int, len(allLines))
	for i, ent := range allLines {
		lineStarts[i] = normBuf.Len()
		normBuf.WriteString(ent.rawLine)
		if i < retainedCount || !hasPending {
			normBuf.WriteByte('\n')
		}
		lineEnds[i] = normBuf.Len()
	}
	normJoined := normBuf.String()
	mlSpans := mergeSortedDiagIntervals(collectLiteralSecretSpans(normJoined, multilineSecrets))
	cPrefTainted := make([]bool, len(allLines))
	cPrefSingleTainted := make([]bool, len(allLines))
	cPrefMultiTainted := make([]bool, len(allLines))
	anyCPrefTainted := false
	for k, ent := range allLines {
		if ent.suppress || ent.collapsedIntoNext || ent.fromRetained || ent.collapsedPrefixLen <= 0 || ent.collapsedPrefixLen > len(ent.cleanLine) {
			continue
		}
		if hasCPrefSecret(ent.cleanLine[:ent.collapsedPrefixLen]) {
			cPrefTainted[k] = true
			cPrefSingleTainted[k] = true
			anyCPrefTainted = true
		}
	}
	if len(mlSpans) == 0 && !anyCPrefTainted {
		return fallback()
	}

	extraByLine := make([][]diagSpan, len(allLines))
	crossesNext := make([]bool, len(allLines))
	lastMatchedSegIdx := -1
	lineCursor := 0
	for _, sp := range mlSpans {
		for lineCursor < len(allLines) && lineEnds[lineCursor] <= sp.start {
			lineCursor++
		}
		for j := lineCursor; j < len(allLines) && lineStarts[j] < sp.end; j++ {
			sOff := max(0, sp.start-lineStarts[j])
			eOff := min(len(allLines[j].rawLine), sp.end-lineStarts[j])
			if eOff > sOff {
				extraByLine[j] = append(extraByLine[j], diagSpan{
					start: sOff,
					end:   eOff,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				if j < retainedCount && segIdxForAllLine[j] > lastMatchedSegIdx {
					lastMatchedSegIdx = segIdxForAllLine[j]
				}
			}
			if sp.end > lineEnds[j] {
				crossesNext[j] = true
			}
		}
		for lineCursor < len(allLines) && lineEnds[lineCursor] <= sp.end {
			lineCursor++
		}
	}

	diagSpansCoveredBy := func(applied, cur []diagSpan) bool {
		if len(cur) == 0 {
			return true
		}
		if len(applied) == 0 {
			return false
		}
		ai := 0
		for _, sp := range cur {
			for ai < len(applied) && applied[ai].end < sp.end {
				ai++
			}
			if ai >= len(applied) || applied[ai].start > sp.start || sp.end > applied[ai].end {
				return false
			}
		}
		return true
	}

	for k, ent := range allLines {
		if ent.suppress || ent.collapsedIntoNext || ent.fromRetained || ent.collapsedPrefixLen <= 0 || ent.collapsedPrefixLen > len(ent.cleanLine) {
			continue
		}
		for j := k - 1; j >= 0 && ((allLines[j].collapsedIntoNext && allLines[j].cleanStart == ent.cleanStart) || allLines[j].suppress); j-- {
			if allLines[j].collapsedIntoNext && allLines[j].collapsedPrefixContrib {
				hasUntrackedExtra := len(extraByLine[j]) > 0 && !diagSpansCoveredBy(allLines[j].collapsedAppliedSpans, extraByLine[j])
				hasUntrackedCross := crossesNext[j] && !allLines[j].collapsedAppliedCross
				if hasUntrackedExtra || hasUntrackedCross {
					cPrefTainted[k] = true
					cPrefMultiTainted[k] = true
					break
				}
			}
		}
	}

	rebuiltLines := make([]string, len(allLines))
	rebuiltLineBarriers := make([][]diagQuoteBarrier, len(allLines))
	hasBarrierAtPos := func(barriers []diagQuoteBarrier, pos int) bool {
		for _, br := range barriers {
			if br.pos == pos {
				return true
			}
		}
		return false
	}
	attachTaintedPrefixAndBarrier := func(line string, barriers []diagQuoteBarrier, hadPrefSnap, snapKnown, snapQuoted bool) (string, []diagQuoteBarrier) {
		markerLen := leadingRedactedMarkerLen(line)
		if markerLen == 0 {
			shifted := make([]diagQuoteBarrier, len(barriers))
			for i, br := range barriers {
				shifted[i] = br
				shifted[i].pos += len("[REDACTED]")
			}
			barriers = shifted
			line = "[REDACTED]" + line
			markerLen = len("[REDACTED]")
		}
		if hadPrefSnap && !hasBarrierAtPos(barriers, markerLen) {
			barriers = appendDiagQuoteBarrierRelSorted(barriers, diagQuoteBarrier{
				pos:               markerLen,
				enterLogfmtKnown:  snapKnown,
				enterLogfmtQuoted: snapKnown && snapQuoted,
			})
		}
		return line, barriers
	}
	findKnownBarrierAtPos := func(barriers []diagQuoteBarrier, pos int) (bool, bool) {
		for _, br := range barriers {
			if br.pos == pos && br.enterLogfmtKnown {
				return br.enterLogfmtQuoted, true
			}
		}
		return false, false
	}
	reconcilePreservedLeadingBarrier := func(
		effEnt diagRawLineEntry,
		effExtra []diagSpan,
		tailClean string,
		tailBarriers []diagQuoteBarrier,
		tailMeta diagPreservedTailApplyMeta,
		hadInitRedactedPrefix bool,
		atRawLineStart bool,
		isCPrefUntrusted bool,
	) (string, []diagQuoteBarrier) {
		effEntryLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(effEnt.rawLine, effEnt.inPEM, effEnt.pendQuote, effEnt.pendLogfmt, !effEnt.trimmedTail)
		markerLen := leadingRedactedMarkerLen(tailClean)
		if markerLen == 0 {
			if isCPrefUntrusted {
				return attachTaintedPrefixAndBarrier(tailClean, tailBarriers, true, false, false)
			}
			return attachTaintedPrefixAndBarrier(tailClean, tailBarriers, true, true, effEntryLogfmt)
		}
		probeLeadExitWithSpans := func(probeSpans []diagSpan) (string, bool, bool, string) {
			clean, _, _, _, _, _, leadExit, hasLead, leadRaw := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
				effEnt.rawLine,
				effEnt.inPEM,
				effEnt.pendBearer,
				effEnt.pendFold,
				effEnt.pendExplicitBearer,
				effEnt.pendExplicitAuthHeaderOnly,
				effEnt.pendExplicitAuthArray,
				effEnt.pendQuote,
				effEnt.pendLogfmt || effEnt.pendQuote == diagOpenQuoteEscapedLogfmt,
				preparedSecrets,
				redactedExporterForms,
				probeSpans,
				false,
				!effEnt.trimmedTail,
			)
			return clean, leadExit, hasLead, leadRaw
		}
		probeConsumesLeadingTailGap := func(probeClean, leadRaw string) bool {
			tailRest := tailClean[markerLen:]
			if tailRest == "" {
				return len(leadRaw) == len(effEnt.rawLine)
			}
			if len(effEnt.rawLine) > len(tailRest) && strings.HasSuffix(effEnt.rawLine, tailRest) {
				return len(leadRaw) == len(effEnt.rawLine)-len(tailRest)
			}
			if pLen := leadingRedactedMarkerLen(probeClean); pLen > 0 && probeClean[pLen:] == tailRest {
				return true
			}
			return false
		}
		exactKnown := true
		exactQuoted := effEntryLogfmt
		keepExisting := false
		switch markerLen {
		case len("[REDACTED]"), len("[REDACTED_PRIVATE_KEY]"):
			if isCPrefUntrusted {
				exactKnown = false
				exactQuoted = false
				break
			}
			_, hasKnownTail := findKnownBarrierAtPos(tailBarriers, markerLen)
			startPos := 0
			startKnown := true
			startQuoted := effEntryLogfmt
			if hadInitRedactedPrefix {
				startPos = leadingRedactedMarkerLen(effEnt.cleanLine)
				startQuoted, startKnown = findKnownBarrierAtPos(effEnt.quoteBarriersRel, startPos)
			}
			consumedEnd := -1
			if tailMeta.leadCleanValid && tailMeta.leadCleanEnd >= startPos && tailMeta.leadCleanEnd <= len(effEnt.cleanLine) {
				consumedEnd = tailMeta.leadCleanEnd
			} else if tailSuffix := tailClean[markerLen:]; tailSuffix == "" || strings.HasSuffix(effEnt.cleanLine[startPos:], tailSuffix) {
				consumedEnd = len(effEnt.cleanLine) - len(tailSuffix)
			}
			hasExplicitUnknownBarrierInRange := func(lo, hi int) bool {
				for _, br := range effEnt.quoteBarriersRel {
					if br.pos >= lo && br.pos <= hi && !br.enterLogfmtKnown {
						return true
					}
				}
				return false
			}
			if consumedEnd >= startPos {
				curPos := startPos
				curKnown := startKnown
				curQuoted := startQuoted
				for _, br := range effEnt.quoteBarriersRel {
					if br.pos >= startPos && br.pos <= consumedEnd && br.pos >= curPos {
						if !br.enterLogfmtKnown {
							curPos = br.pos
							curKnown = false
							curQuoted = false
							continue
						}
						curPos = br.pos
						curQuoted = br.enterLogfmtQuoted
						curKnown = true
					}
				}
				remaining := effEnt.cleanLine[curPos:consumedEnd]
				switch {
				case curKnown && !strings.Contains(remaining, "[REDACTED"):
					if remaining == "" {
						exactQuoted = curQuoted
					} else {
						exactQuoted = stepLogfmtQuotedSlice(remaining, curQuoted, curPos == 0 && !effEnt.trimmedTail)
					}
				case !effEnt.trimmedTail:
					probeSpans := effExtra
					usedFailClosedResolved := tailMeta.usedFailClosed && tailMeta.failClosedRawEnd > 0
					if usedFailClosedResolved {
						probeSpans = []diagSpan{{
							start: 0,
							end:   min(len(effEnt.rawLine), tailMeta.failClosedRawEnd),
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						}}
					}
					probeClean, leadExit, hasLead, leadRaw := probeLeadExitWithSpans(probeSpans)
					hasExplicitUnknownInGap := hasExplicitUnknownBarrierInRange(startPos, consumedEnd)
					verbatimAlignedPrefix := hadInitRedactedPrefix &&
						startPos > 0 &&
						!hasExplicitUnknownInGap &&
						!effEnt.inPEM &&
						!strings.Contains(remaining, "[REDACTED") &&
						len(effEnt.rawLine) >= consumedEnd &&
						effEnt.rawLine[:consumedEnd] == effEnt.cleanLine[:consumedEnd] &&
						((effEnt.cleanLine[consumedEnd:] == "" && len(effEnt.rawLine) == consumedEnd) ||
							(effEnt.cleanLine[consumedEnd:] != "" && effEnt.rawLine[consumedEnd:] == effEnt.cleanLine[consumedEnd:]))
					switch {
					case hasLead && !hasExplicitUnknownInGap && (usedFailClosedResolved || probeConsumesLeadingTailGap(probeClean, leadRaw)):
						exactQuoted = leadExit
					case hasKnownTail:
						keepExisting = true
					case verbatimAlignedPrefix:
						exactQuoted = stepLogfmtQuotedSlice(effEnt.cleanLine[:consumedEnd], effEntryLogfmt, atRawLineStart)
					default:
						// Untrimmed probe yielded no leading redaction covering the full gap
						// without bypassing an explicit unknown barrier, and no known barrier
						// or verbatim prefix explains the marker; fail closed.
						exactKnown = false
						exactQuoted = false
					}
				case hasKnownTail:
					keepExisting = true
				default:
					// Trimmed line lost prefix bytes and has no known barrier across its leading
					// or intermediate [REDACTED] marker. Only resolve via Round-1 rawLine probing
					// when effExtra is empty and the leading redaction in rawLine consumes all
					// bytes immediately preceding cleanRest; otherwise fail closed.
					resolved := false
					if len(effExtra) == 0 && hadInitRedactedPrefix && startPos > 0 && !strings.Contains(remaining, "[REDACTED") && !hasExplicitUnknownBarrierInRange(startPos, consumedEnd) {
						cleanRest := effEnt.cleanLine[startPos:]
						if cleanRest != "" && len(effEnt.rawLine) > len(cleanRest) && strings.HasSuffix(effEnt.rawLine, cleanRest) {
							rawPrefixLen := len(effEnt.rawLine) - len(cleanRest)
							if _, leadExit, hasLead, leadRaw := probeLeadExitWithSpans(nil); hasLead && len(leadRaw) == rawPrefixLen {
								exactQuoted = leadExit
								resolved = true
							}
						}
					}
					if !resolved {
						exactKnown = false
						exactQuoted = false
					}
				}
			} else {
				switch {
				case !effEnt.trimmedTail:
					probeClean, leadExit, hasLead, leadRaw := probeLeadExitWithSpans(effExtra)
					hasExplicitUnknownAtLead := hasExplicitUnknownBarrierInRange(startPos, len(effEnt.cleanLine))
					switch {
					case hasLead && !hasExplicitUnknownAtLead && probeConsumesLeadingTailGap(probeClean, leadRaw):
						exactQuoted = leadExit
					case hasKnownTail:
						keepExisting = true
					default:
						exactKnown = false
						exactQuoted = false
					}
				case hasKnownTail:
					keepExisting = true
				default:
					exactKnown = false
					exactQuoted = false
				}
			}
		}
		if !keepExisting {
			tailBarriers = appendDiagQuoteBarrierRelSorted(tailBarriers, diagQuoteBarrier{
				pos:               markerLen,
				enterLogfmtKnown:  exactKnown,
				enterLogfmtQuoted: exactKnown && exactQuoted,
			})
		}
		return tailClean, tailBarriers
	}

	prevVisibleCrossed := false
	crossChainActive := false
	crossChainLogfmt := false
	crossChainKnown := false
	computeChainLogfmtBeforeTrailingRedaction := func(lineClean string, lineBarriers []diagQuoteBarrier, effRaw string, trailStart, preservedPrefixLen int, entryLogfmt, entryKnown, atLineStart, opaqueRawFallback, canUseLeadExit bool, leadRaw string, leadExitKnown bool, pendQuote diagOpenQuoteKind) (bool, bool) {
		if !strings.Contains(lineClean, "[REDACTED") {
			if opaqueRawFallback || !entryKnown || lineClean == "" {
				return false, false
			}
			for _, br := range lineBarriers {
				if br.pos <= len(lineClean) && !br.enterLogfmtKnown {
					return false, false
				}
			}
			return stepLogfmtQuotedSlice(effRaw[:min(len(effRaw), trailStart)], entryLogfmt, atLineStart), true
		}
		visLen := len(lineClean)
		if strings.HasSuffix(lineClean, "[REDACTED]") {
			visLen -= len("[REDACTED]")
		} else if strings.HasSuffix(lineClean, "[REDACTED_PRIVATE_KEY]") {
			visLen -= len("[REDACTED_PRIVATE_KEY]")
		}
		visPrefix := lineClean[:max(0, visLen)]
		if len(visPrefix) < preservedPrefixLen || (len(visPrefix) <= preservedPrefixLen && trailStart > 0 && preservedPrefixLen <= len(lineClean) &&
			(strings.HasPrefix(lineClean[preservedPrefixLen:], "[REDACTED]") || strings.HasPrefix(lineClean[preservedPrefixLen:], "[REDACTED_PRIVATE_KEY]"))) {
			return false, false
		}
		curPos := 0
		curQuoted := entryLogfmt
		curKnown := entryKnown
		for _, br := range lineBarriers {
			if br.pos >= curPos && br.pos <= len(visPrefix) {
				if !br.enterLogfmtKnown {
					curKnown = false
					curQuoted = false
					curPos = br.pos
					continue
				}
				curPos = br.pos
				curQuoted = br.enterLogfmtQuoted
				curKnown = true
			}
		}
		rem := visPrefix[curPos:]
		if !curKnown {
			return false, false
		}
		if strings.Contains(rem, "[REDACTED") {
			leadMLen := leadingRedactedMarkerLen(visPrefix)
			leadRawLen := len(leadRaw)
			if canUseLeadExit && curPos == 0 && !opaqueRawFallback && atLineStart && leadExitKnown &&
				leadMLen > 0 && !strings.Contains(visPrefix[leadMLen:], "[REDACTED") &&
				leadRawLen > 0 && leadRawLen <= trailStart && trailStart <= len(effRaw) &&
				visPrefix[leadMLen:] == effRaw[leadRawLen:trailStart] {
				return stepLogfmtAfterLeadRaw(effRaw, pendQuote, entryLogfmt, true, leadRaw, visPrefix[leadMLen:])
			}
			return false, false
		}
		if opaqueRawFallback || !atLineStart || curPos != 0 || trailStart > len(effRaw) || visPrefix != effRaw[:trailStart] {
			return false, false
		}
		if rem == "" {
			return curQuoted, true
		}
		return stepLogfmtQuotedSlice(rem, curQuoted, true), true
	}
	rebuiltLeadExitKnown := make([]bool, len(allLines))
	rebuiltLeadExitLogfmt := make([]bool, len(allLines))
	rebuiltLeadRaw := make([]string, len(allLines))
	rebuiltHasLeadRaw := make([]bool, len(allLines))
	crossChainLeadKnown := make([]bool, len(allLines))
	for i := range crossChainLeadKnown {
		crossChainLeadKnown[i] = true
	}
	cPrefUntrustedByLine := make([]bool, len(allLines))
	cPrefCleanLen := make([]int, len(allLines))
	hiddenCrossChainTrusted := true
	isCleanOverlapCollapsedHead := func(idx int) bool {
		if idx < 0 || idx+1 >= len(allLines) || !crossesNext[idx] || (idx > 0 && crossesNext[idx-1]) {
			return false
		}
		h := allLines[idx]
		nextEnt := allLines[idx+1]
		cLen := nextEnt.collapsedPrefixLen
		if !h.collapsedIntoNext || !h.overlapPreserved || h.suppress || h.inPEM || h.trimmedTail || h.fromRetained ||
			h.pendQuote != diagOpenQuoteNone || h.exitQuote != diagOpenQuoteNone || h.pendLogfmt ||
			h.quoteBarrierAfter || len(h.quoteBarriersRel) > 0 ||
			cLen <= 0 || cLen > len(h.rawLine) || len(nextEnt.cleanLine) < cLen ||
			h.rawLine[:cLen] != nextEnt.cleanLine[:cLen] ||
			len(extraByLine[idx]) == 0 || extraByLine[idx][0].start != cLen ||
			strings.Contains(nextEnt.cleanLine[:cLen], "[REDACTED") {
			return false
		}
		for _, sp := range h.collapsedAppliedSpans {
			if sp.start < cLen {
				return false
			}
		}
		return true
	}
	hasQuoteOrSlash := func(s string) bool {
		return strings.IndexByte(s, '"') >= 0 || strings.IndexByte(s, '\\') >= 0
	}
	isCleanLegacyCollapsedLine := func(idx int, h diagRawLineEntry) bool {
		if !h.collapsedIntoNext || h.overlapPreserved || h.suppress || h.collapsedAppliedCross || len(h.collapsedAppliedSpans) > 0 || len(extraByLine[idx]) == 0 {
			return false
		}
		pos := 0
		for _, sp := range extraByLine[idx] {
			s := max(pos, min(sp.start, len(h.rawLine)))
			if s > pos && hasQuoteOrSlash(h.rawLine[pos:s]) {
				return false
			}
			if sp.end > pos {
				pos = min(sp.end, len(h.rawLine))
			}
		}
		return pos >= len(h.rawLine) || !hasQuoteOrSlash(h.rawLine[pos:])
	}
	isCleanHiddenCrossLine := func(idx int, h diagRawLineEntry) bool {
		if h.inPEM || h.trimmedTail || h.fromRetained ||
			(h.overlapPreserved && !isCleanOverlapCollapsedHead(idx)) ||
			(!h.overlapPreserved && h.collapsedIntoNext && !isCleanLegacyCollapsedLine(idx, h)) ||
			(h.suppress && h.collapsedIntoNext) ||
			h.pendQuote != diagOpenQuoteNone || h.pendLogfmt ||
			(h.quoteBarrierAfter && !h.quoteBarrierKnown) ||
			(h.suppress && !h.quoteBarrierAfter) {
			return false
		}
		for _, br := range h.quoteBarriersRel {
			if !br.enterLogfmtKnown {
				return false
			}
		}
		return true
	}
	prevSegLineExitKnown := segStart == 0
	prevSegLineExitLogfmt := prevSegLineExitKnown && segEntryInLogfmt
	updatePrevSegLineExit := func(ent diagRawLineEntry, cleanLine string, barriers []diagQuoteBarrier, crossing, isUntrusted, rewritten bool) {
		if crossing || isUntrusted || rewritten || ent.trimmedTail || ent.inPEM || ent.pendQuote != diagOpenQuoteNone || ent.exitQuote != diagOpenQuoteNone {
			prevSegLineExitKnown = false
			prevSegLineExitLogfmt = false
			return
		}
		if ent.fromRetained {
			if ent.exitLogfmtKnown && !ent.quoteBarrierAfter && len(barriers) == 0 && !strings.Contains(cleanLine, "[REDACTED") {
				prevSegLineExitKnown = true
				prevSegLineExitLogfmt = ent.exitLogfmt
			} else {
				prevSegLineExitKnown = false
				prevSegLineExitLogfmt = false
			}
			return
		}
		if ent.overlapPreserved {
			if ent.collapsedPrefixLen == 0 && !ent.quoteBarrierAfter && len(barriers) == 0 &&
				cleanLine == ent.rawLine && !strings.Contains(cleanLine, "[REDACTED") {
				prevSegLineExitKnown, prevSegLineExitLogfmt = stepLogfmtWithTypedBarriers(cleanLine, nil, prevSegLineExitKnown, prevSegLineExitLogfmt)
			} else {
				prevSegLineExitKnown = false
				prevSegLineExitLogfmt = false
			}
			return
		}
		if ent.quoteBarrierAfter {
			prevSegLineExitKnown = ent.quoteBarrierKnown
			prevSegLineExitLogfmt = ent.quoteBarrierKnown && ent.quoteBarrierLogfmt
			return
		}
		if len(barriers) == 0 && !strings.Contains(cleanLine, "[REDACTED") {
			prevSegLineExitKnown, prevSegLineExitLogfmt = stepLogfmtWithTypedBarriers(cleanLine, nil, prevSegLineExitKnown, prevSegLineExitLogfmt)
			return
		}
		prevSegLineExitKnown = false
		prevSegLineExitLogfmt = false
	}
	type segShortFoldDefer struct {
		lineIdx int
		token   string
	}
	var segDefers []segShortFoldDefer
	for k, ent := range allLines {
		if ent.suppress || ent.collapsedIntoNext {
			if k < retainedCount && !ent.continuedShortFold {
				segDefers = nil
			}
			rebuiltLines[k] = ""
			prevVisibleCrossed = prevVisibleCrossed && crossesNext[k]
			if !crossesNext[k] {
				crossChainActive = false
				crossChainKnown = false
				hiddenCrossChainTrusted = true
			} else {
				hiddenCrossChainTrusted = hiddenCrossChainTrusted && isCleanHiddenCrossLine(k, ent) && ent.exitQuote == diagOpenQuoteNone
			}
			if !ent.collapsedIntoNext {
				if !crossesNext[k] && ent.quoteBarrierAfter {
					prevSegLineExitKnown = ent.quoteBarrierKnown
					prevSegLineExitLogfmt = ent.quoteBarrierKnown && ent.quoteBarrierLogfmt
				} else {
					prevSegLineExitKnown = false
					prevSegLineExitLogfmt = false
				}
			} else if !crossesNext[k] || !isCleanHiddenCrossLine(k, ent) || ent.exitQuote != diagOpenQuoteNone {
				prevSegLineExitKnown = false
				prevSegLineExitLogfmt = false
				hiddenCrossChainTrusted = false
			}
			continue
		}
		if !cPrefTainted[k] && len(extraByLine[k]) == 0 {
			rebuiltLines[k] = ent.cleanLine
			rebuiltLineBarriers[k] = ent.quoteBarriersRel
			if k < retainedCount {
				if !ent.continuedShortFold {
					segDefers = nil
				}
				if ent.deferShortFoldTok != "" && ent.resolvedShortFoldEnd == 0 {
					segDefers = append(segDefers, segShortFoldDefer{lineIdx: k, token: ent.deferShortFoldTok})
				}
			}
			prevVisibleCrossed = false
			crossChainActive = false
			crossChainKnown = false
			hiddenCrossChainTrusted = true
			updatePrevSegLineExit(ent, rebuiltLines[k], rebuiltLineBarriers[k], false, false, false)
			continue
		}
		effEnt := ent
		effExtra := extraByLine[k]
		if effEnt.inPEM && (effEnt.trimmedTail || effEnt.overlapPreserved) {
			if effPEMLine, effPEMOff, effPEMExited := effectiveNonPEMDiagLine(effEnt.rawLine, true); effPEMExited && effPEMOff > 0 {
				effEnt.rawLine = effPEMLine
				effEnt.inPEM = false
				effExtra = shiftDiagSpansByOffset(effExtra, effPEMOff)
				if !cPrefTainted[k] && len(effExtra) == 0 {
					rebuiltLines[k] = effEnt.cleanLine
					rebuiltLineBarriers[k] = effEnt.quoteBarriersRel
					if k < retainedCount {
						if !ent.continuedShortFold {
							segDefers = nil
						}
						if ent.deferShortFoldTok != "" && ent.resolvedShortFoldEnd == 0 {
							segDefers = append(segDefers, segShortFoldDefer{lineIdx: k, token: ent.deferShortFoldTok})
						}
					}
					prevVisibleCrossed = false
					crossChainActive = false
					crossChainKnown = false
					hiddenCrossChainTrusted = true
					updatePrevSegLineExit(effEnt, rebuiltLines[k], rebuiltLineBarriers[k], false, false, false)
					continue
				}
			}
		}
		collapseFromPrev := prevVisibleCrossed
		collapseIntoNext := crossesNext[k]
		preferExtraCredOverPEM := collapseFromPrev || collapseIntoNext
		var hadInitRedactedPrefix bool
		cPrefUntrusted := false
		var sanitizedCPref string
		var sanitizedPrefBarriers []diagQuoteBarrier
		cPrefExitLogfmt := false
		prependSanitizedCPref := func(tailLine string, tailBarriers []diagQuoteBarrier) (string, []diagQuoteBarrier) {
			if sanitizedCPref == "" {
				return tailLine, tailBarriers
			}
			merged := slices.Clone(sanitizedPrefBarriers)
			for _, br := range tailBarriers {
				merged = appendDiagQuoteBarrierRelSorted(merged, diagQuoteBarrier{
					pos:               len(sanitizedCPref) + br.pos,
					enterLogfmtKnown:  br.enterLogfmtKnown,
					enterLogfmtQuoted: br.enterLogfmtQuoted,
				})
			}
			return sanitizedCPref + tailLine, merged
		}
		skipToCrossUpdate := false
		if cPrefTainted[k] {
			cPrefLen := ent.collapsedPrefixLen
			cPref := ent.cleanLine[:cPrefLen]
			prefixBarriers, rawTailBarriers, hasPrefSnap, prefSnapKnown, _ := splitCollapsedPrefixBarriers(ent.quoteBarriersRel, cPrefLen)
			hasUnknownPrefBarrier := false
			for _, br := range prefixBarriers {
				if !br.enterLogfmtKnown {
					hasUnknownPrefBarrier = true
					break
				}
			}
			cPrefEntryKnown, cPrefEntryLogfmt := prevSegLineExitKnown, prevSegLineExitLogfmt
			if isFreshDiagStructuredRecordLine(cPref) {
				cPrefEntryKnown = true
				cPrefEntryLogfmt = false
			}
			cPrefHasQuote := strings.IndexByte(cPref, '"') >= 0
			mPrefLeadLen := leadingRedactedMarkerLen(cPref)
			mTailLeadLen := leadingRedactedMarkerLen(ent.cleanLine[cPrefLen:])
			tailBarriersAllowCPref := len(rawTailBarriers) == 0 ||
				(!effEnt.trimmedTail &&
					mTailLeadLen > 0 &&
					len(rawTailBarriers) == 1 &&
					rawTailBarriers[0].pos == mTailLeadLen &&
					rawTailBarriers[0].enterLogfmtKnown)
			hiddenCrossChainAllowsCPref := k == 0 ||
				(!allLines[k-1].collapsedIntoNext && (!crossesNext[k-1] || !allLines[k-1].suppress)) ||
				hiddenCrossChainTrusted
			canSanitizeCPref := cPrefSingleTainted[k] &&
				!cPrefMultiTainted[k] &&
				cPrefHasQuote &&
				effEnt.pendQuote == diagOpenQuoteNone &&
				tailBarriersAllowCPref &&
				hiddenCrossChainAllowsCPref &&
				!effEnt.trimmedTail &&
				!effEnt.fromRetained &&
				!hasUnknownPrefBarrier &&
				!hasPrefSnap &&
				len(prefixBarriers) == 0 &&
				mPrefLeadLen == 0 &&
				(len(effExtra) > 0 || leadingRedactedMarkerLen(ent.cleanLine[cPrefLen:]) > 0) &&
				cPrefEntryKnown &&
				!strings.Contains(cPref, "[REDACTED")
			if canSanitizeCPref {
				cPrefSpans := mergeDiagRedactionSpans(collectSegmentSpansWithTypedQuoteBarriers(
					cPref+"\n", nil, cPrefEntryLogfmt, preparedSecrets, redactedExporterForms,
				))
				// Passing positions=nil produces nil mapped barriers; quote/validity parity is verified directly below.
				cleanCPrefNL, _, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(
					cPref+"\n", cPrefSpans, nil, 0, nil, nil, 1,
				)
				cleanCPref := strings.TrimSuffix(cleanCPrefNL, "\n")
				rawExitKnown, rawExitLogfmt := stepLogfmtQuotedSliceWithValidity(cPref, cPrefEntryLogfmt, true)
				cleanExitKnown, cleanExitLogfmt := stepLogfmtQuotedSliceWithValidity(cleanCPref, cPrefEntryLogfmt, true)
				if !rawExitKnown || !cleanExitKnown || cleanExitLogfmt != rawExitLogfmt ||
					cPrefSpansAlterLogfmtQuoteState(cPref, cPrefSpans) ||
					len(cPrefSpans) == 0 {
					canSanitizeCPref = false
				} else {
					sanitizedCPref = cleanCPref
					sanitizedPrefBarriers = nil
					cPrefExitLogfmt = cleanExitLogfmt
					cPrefCleanLen[k] = len(cleanCPref)
					effEnt.pendLogfmt = cPrefExitLogfmt
				}
			}
			cPrefUntrusted = effEnt.pendQuote != diagOpenQuoteNone ||
				(!canSanitizeCPref && effEnt.pendLogfmt) ||
				!tailBarriersAllowCPref ||
				(len(rawTailBarriers) > 0 && sanitizedCPref == "") ||
				hasUnknownPrefBarrier ||
				(hasPrefSnap && !prefSnapKnown) ||
				(!canSanitizeCPref && cPrefSingleTainted[k] && cPrefHasQuote)
			cPrefUntrustedByLine[k] = cPrefUntrusted
			dropStaleTailLeadBarrier := sanitizedCPref != "" && tailBarriersAllowCPref && mTailLeadLen > 0 &&
				len(rawTailBarriers) == 1 && rawTailBarriers[0].pos == mTailLeadLen &&
				(effEnt.overlapPreserved || len(effExtra) > 0)
			var tailBarriers []diagQuoteBarrier
			for _, br := range rawTailBarriers {
				if br.pos > 0 {
					if dropStaleTailLeadBarrier && br.pos == mTailLeadLen {
						continue
					}
					if cPrefUntrusted {
						br.enterLogfmtKnown = false
						br.enterLogfmtQuoted = false
					}
					tailBarriers = append(tailBarriers, br)
				}
			}
			effEnt.cleanLine = ent.cleanLine[cPrefLen:]
			effEnt.collapsedPrefixLen = 0
			effEnt.quoteBarriersRel = tailBarriers
			initMarkerLen := leadingRedactedMarkerLen(effEnt.cleanLine)
			hadInitRedactedPrefix = initMarkerLen > 0
			if len(effExtra) == 0 && (effEnt.trimmedTail || effEnt.overlapPreserved || !hadInitRedactedPrefix) {
				emptyMeta := diagPreservedTailApplyMeta{leadCleanValid: initMarkerLen > 0, leadCleanEnd: initMarkerLen}
				tailLine, tailBarriersOut := reconcilePreservedLeadingBarrier(effEnt, nil, effEnt.cleanLine, effEnt.quoteBarriersRel, emptyMeta, hadInitRedactedPrefix, false, cPrefUntrusted)
				rebuiltLines[k], rebuiltLineBarriers[k] = prependSanitizedCPref(tailLine, tailBarriersOut)
				skipToCrossUpdate = true
			}
		}
		prevSuppressedKnown := k > 0 && allLines[k-1].suppress && allLines[k-1].quoteBarrierAfter && allLines[k-1].quoteBarrierKnown && !allLines[k-1].trimmedTail && !allLines[k-1].fromRetained
		prevCollapsedTrusted := k > 0 && allLines[k-1].collapsedIntoNext && hiddenCrossChainTrusted && cPrefTainted[k] && !cPrefUntrusted
		hasUnverifiedPrevCross := (collapseFromPrev && !crossChainKnown) ||
			((!collapseFromPrev || !crossChainActive) && k > 0 && crossesNext[k-1] && !prevSuppressedKnown && !prevCollapsedTrusted)
		hiddenCrossChainTrusted = true
		if !skipToCrossUpdate {
			if len(effExtra) > 0 && effExtra[0].start == 0 && (cPrefUntrusted || hasUnverifiedPrevCross) {
				crossChainLeadKnown[k] = false
			}
			switch {
			case effEnt.trimmedTail || effEnt.overlapPreserved:
				if cPrefLen := effEnt.collapsedPrefixLen; cPrefLen > 0 && cPrefLen <= len(effEnt.cleanLine) {
					preservedCPref := effEnt.cleanLine[:cPrefLen]
					prefixBarriers, tailBarriers, _, _, _ := splitCollapsedPrefixBarriers(effEnt.quoteBarriersRel, cPrefLen)
					tailEnt := effEnt
					tailEnt.cleanLine = effEnt.cleanLine[cPrefLen:]
					tailEnt.collapsedPrefixLen = 0
					tailEnt.quoteBarriersRel = tailBarriers
					tailClean, mappedTailBarriers := applyExtraSpansToPreservedTailWithBarriers(tailEnt, effExtra)
					rebuiltLines[k] = preservedCPref + tailClean
					mergedBarriers := prefixBarriers
					for _, br := range mappedTailBarriers {
						mergedBarriers = appendDiagQuoteBarrierRelSorted(mergedBarriers, diagQuoteBarrier{
							pos:               cPrefLen + br.pos,
							enterLogfmtKnown:  br.enterLogfmtKnown,
							enterLogfmtQuoted: br.enterLogfmtQuoted,
						})
					}
					rebuiltLineBarriers[k] = mergedBarriers
				} else {
					tailClean, tailBarriers, tailMeta := applyExtraSpansToPreservedTailWithBarriersMeta(effEnt, effExtra)
					hasMappedLeadBarrier := false
					if mLen := leadingRedactedMarkerLen(tailClean); mLen > 0 {
						_, hasMappedLeadBarrier = findKnownBarrierAtPos(tailBarriers, mLen)
					}
					if cPrefTainted[k] || (len(effExtra) > 0 && hasMappedLeadBarrier) {
						initHadRedacted := hadInitRedactedPrefix
						if !cPrefTainted[k] {
							initHadRedacted = leadingRedactedMarkerLen(effEnt.cleanLine) > 0
						}
						tailClean, tailBarriers = reconcilePreservedLeadingBarrier(effEnt, effExtra, tailClean, tailBarriers, tailMeta, initHadRedacted, !cPrefTainted[k] && ent.collapsedPrefixLen == 0, cPrefUntrusted)
					}
					rebuiltLines[k], rebuiltLineBarriers[k] = prependSanitizedCPref(tailClean, tailBarriers)
				}
			case effEnt.fromRetained:
				rebuiltLines[k], rebuiltLineBarriers[k] = applyDiagRedactionSpansWithTypedMappedPositions(effEnt.cleanLine, effExtra, effEnt.quoteBarriersRel)
			default:
				var preservedCPref string
				var prefixBarriers []diagQuoteBarrier
				normBarriers := effEnt.quoteBarriersRel
				if !cPrefTainted[k] && effEnt.collapsedPrefixLen > 0 && effEnt.collapsedPrefixLen <= len(effEnt.cleanLine) {
					preservedCPref = effEnt.cleanLine[:effEnt.collapsedPrefixLen]
					prefixBarriers, normBarriers, _, _, _ = splitCollapsedPrefixBarriers(effEnt.quoteBarriersRel, effEnt.collapsedPrefixLen)
				}
				pendQuoteForBuild := effEnt.pendQuote
				pendLogfmtForBuild := effEnt.pendLogfmt || effEnt.pendQuote == diagOpenQuoteEscapedLogfmt
				if cPrefUntrusted {
					pendQuoteForBuild = diagOpenQuoteNone
					pendLogfmtForBuild = false
				} else if crossChainActive && collapseFromPrev && !cPrefTainted[k] && len(effExtra) > 0 && effExtra[0].start == 0 {
					pendLogfmtForBuild = crossChainLogfmt
					crossChainLeadKnown[k] = crossChainKnown
				}
				callExtra := effExtra
				if !effEnt.fromRetained && ent.resolvedShortFoldEnd > ent.resolvedShortFoldStart {
					switch {
					case !effEnt.trimmedTail && effEnt.rawLine == ent.rawLine && ent.resolvedShortFoldEnd <= len(effEnt.rawLine):
						callExtra = append(slices.Clone(effExtra), diagSpan{
							start: ent.resolvedShortFoldStart,
							end:   ent.resolvedShortFoldEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					case effEnt.trimmedTail || effEnt.rawLine != ent.rawLine:
						trimOff := len(ent.rawLine) - len(effEnt.rawLine)
						if trimOff >= 0 && strings.HasSuffix(ent.rawLine, effEnt.rawLine) && ent.resolvedShortFoldEnd > trimOff {
							callExtra = append(slices.Clone(effExtra), diagSpan{
								start: max(0, ent.resolvedShortFoldStart-trimOff),
								end:   ent.resolvedShortFoldEnd - trimOff,
								kind:  diagSpanCred,
								repl:  "[REDACTED]",
							})
						}
					}
				}
				rebuilt, _, _, rebuiltNextFold, _, rebuiltContinuedFold, rebuiltDeferFold, rebuiltResolvedFold, _, sup, leadExitLogfmt, hasLeadRedacted, leadRaw := sanitizePEMLineWithExplicitFoldMinOpts(
					effEnt.rawLine,
					effEnt.inPEM,
					effEnt.pendBearer,
					effEnt.pendFold,
					effEnt.pendFoldMin,
					effEnt.pendExplicitBearer,
					effEnt.pendExplicitAuthHeaderOnly,
					effEnt.pendExplicitAuthArray,
					pendQuoteForBuild,
					pendLogfmtForBuild,
					preparedSecrets,
					redactedExporterForms,
					callExtra,
					preferExtraCredOverPEM,
					!effEnt.trimmedTail,
					true,
					true,
				)
				if rebuiltResolvedFold && len(segDefers) > 0 {
					for _, d := range segDefers {
						dk := d.lineIdx
						if allLines[dk].suppress || allLines[dk].collapsedIntoNext || d.token == "" {
							continue
						}
						oldLine := rebuiltLines[dk]
						oldNoCRLen := len(oldLine)
						if oldNoCRLen > 0 && oldLine[oldNoCRLen-1] == '\r' {
							oldNoCRLen--
						}
						if oldNoCRLen >= len(d.token) && oldLine[oldNoCRLen-len(d.token):oldNoCRLen] == d.token {
							delta := len("[REDACTED]") - len(d.token)
							tokStart := oldNoCRLen - len(d.token)
							rebuiltLines[dk] = oldLine[:tokStart] + "[REDACTED]" + oldLine[oldNoCRLen:]
							for bi := range rebuiltLineBarriers[dk] {
								if rebuiltLineBarriers[dk][bi].pos >= oldNoCRLen {
									rebuiltLineBarriers[dk][bi].pos += delta
								} else if rebuiltLineBarriers[dk][bi].pos > tokStart {
									rebuiltLineBarriers[dk][bi].pos = tokStart + len("[REDACTED]")
								}
							}
						}
					}
					segDefers = nil
				} else if !rebuiltContinuedFold || !rebuiltNextFold {
					segDefers = nil
				}
				if sup {
					rebuilt = ""
				} else if k < retainedCount && rebuiltDeferFold != nil && rebuiltNextFold && ent.resolvedShortFoldEnd == 0 {
					tokLen := rebuiltDeferFold.end - rebuiltDeferFold.start
					if tokLen > 0 && rebuiltDeferFold.end == len(effEnt.rawLine) && len(rebuilt) >= tokLen {
						candTok := effEnt.rawLine[rebuiltDeferFold.start:rebuiltDeferFold.end]
						if rebuilt[len(rebuilt)-tokLen:] == candTok {
							segDefers = append(segDefers, segShortFoldDefer{lineIdx: k, token: candTok})
						}
					}
				}
				switch {
				case cPrefTainted[k] && sanitizedCPref != "":
					mLen := leadingRedactedMarkerLen(rebuilt)
					if mLen > 0 && hasLeadRedacted {
						normBarriers = appendDiagQuoteBarrierRelSorted(slices.Clone(normBarriers), diagQuoteBarrier{
							pos:               mLen,
							enterLogfmtKnown:  true,
							enterLogfmtQuoted: leadExitLogfmt,
						})
					} else if mLen == 0 {
						normBarriers = appendDiagQuoteBarrierRelSorted(slices.Clone(normBarriers), diagQuoteBarrier{
							pos:               0,
							enterLogfmtKnown:  true,
							enterLogfmtQuoted: cPrefExitLogfmt,
						})
					}
					var validBarriers []diagQuoteBarrier
					for _, br := range normBarriers {
						if br.pos >= 0 && br.pos <= len(rebuilt) {
							validBarriers = appendDiagQuoteBarrierRelSorted(validBarriers, br)
						}
					}
					rebuiltLines[k], rebuiltLineBarriers[k] = prependSanitizedCPref(rebuilt, validBarriers)
				case cPrefTainted[k]:
					snapKnown, snapQuoted := !cPrefUntrusted, false
					if !cPrefUntrusted {
						effEntryLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(effEnt.rawLine, effEnt.inPEM, effEnt.pendQuote, effEnt.pendLogfmt, !effEnt.trimmedTail)
						switch leadingRedactedMarkerLen(rebuilt) {
						case len("[REDACTED]"), len("[REDACTED_PRIVATE_KEY]"):
							if hasLeadRedacted {
								snapQuoted = leadExitLogfmt
							} else {
								snapQuoted = effEntryLogfmt
							}
						default:
							snapQuoted = effEntryLogfmt
						}
					}
					rebuilt, normBarriers = attachTaintedPrefixAndBarrier(rebuilt, nil, true, snapKnown, snapQuoted)
					var validBarriers []diagQuoteBarrier
					for _, br := range normBarriers {
						if br.pos <= len(rebuilt) {
							validBarriers = appendDiagQuoteBarrierRelSorted(validBarriers, br)
						}
					}
					rebuiltLines[k] = rebuilt
					rebuiltLineBarriers[k] = validBarriers
				case preservedCPref != "":
					rebuiltLines[k] = preservedCPref + rebuilt
					mergedBarriers := slices.Clone(prefixBarriers)
					for _, br := range normBarriers {
						if br.pos == 0 {
							mergedBarriers = appendDiagQuoteBarrierRelSorted(mergedBarriers, diagQuoteBarrier{
								pos:               len(preservedCPref),
								enterLogfmtKnown:  br.enterLogfmtKnown,
								enterLogfmtQuoted: br.enterLogfmtQuoted,
							})
						}
					}
					rebuiltLineBarriers[k] = mergedBarriers
				default:
					rebuiltLines[k] = rebuilt
					rebuiltHasLeadRaw[k] = !sup && hasLeadRedacted
					if rebuiltHasLeadRaw[k] {
						rebuiltLeadRaw[k] = leadRaw
					}
					if !sup && hasLeadRedacted && crossChainLeadKnown[k] {
						rebuiltLeadExitKnown[k] = true
						rebuiltLeadExitLogfmt[k] = leadExitLogfmt
					}
					var validBarriers []diagQuoteBarrier
					for _, br := range normBarriers {
						if br.pos == 0 && br.pos <= len(rebuilt) {
							validBarriers = appendDiagQuoteBarrierRelSorted(validBarriers, br)
						}
					}
					rebuiltLineBarriers[k] = validBarriers
				}
			}
			if (effEnt.trimmedTail || effEnt.overlapPreserved || effEnt.fromRetained) && len(effExtra) > 0 && effExtra[0].start == 0 {
				leadOff := cPrefCleanLen[k]
				leadPos := leadOff + leadingRedactedMarkerLen(rebuiltLines[k][min(len(rebuiltLines[k]), leadOff):])
				_, hasKnownLeadAtMarker := findKnownBarrierAtPos(rebuiltLineBarriers[k], leadPos)
				if !hasKnownLeadAtMarker || hasUnverifiedPrevCross || cPrefUntrusted || effEnt.fromRetained || (effEnt.trimmedTail && collapseFromPrev && leadingRedactedMarkerLen(effEnt.cleanLine) > 0) {
					crossChainLeadKnown[k] = false
				}
			}
		}

		prevVisibleCrossed = crossesNext[k]
		if !crossesNext[k] {
			crossChainActive = false
			crossChainKnown = false
			updatePrevSegLineExit(effEnt, rebuiltLines[k], rebuiltLineBarriers[k], false, cPrefUntrustedByLine[k], cPrefTainted[k] || len(effExtra) > 0)
			continue
		}
		mergedExtra := mergeSortedDiagIntervals(slices.Clone(effExtra))
		if len(mergedExtra) == 0 {
			prevVisibleCrossed = false
			crossChainActive = false
			crossChainKnown = false
			updatePrevSegLineExit(effEnt, rebuiltLines[k], rebuiltLineBarriers[k], false, cPrefUntrustedByLine[k], cPrefTainted[k] || len(effExtra) > 0)
			continue
		}
		effRawForChain, effPEMOffForChain, effPEMClosedForChain := effectiveNonPEMDiagLine(effEnt.rawLine, effEnt.inPEM)
		chainExtra := mergedExtra
		if effPEMClosedForChain && effPEMOffForChain > 0 {
			chainExtra = shiftDiagSpansByOffset(slices.Clone(mergedExtra), effPEMOffForChain)
		}
		preservedPrefixLen := 0
		if cPrefCleanLen[k] > 0 && cPrefCleanLen[k] <= len(rebuiltLines[k]) {
			preservedPrefixLen = cPrefCleanLen[k]
		} else if !cPrefTainted[k] && ent.collapsedPrefixLen > 0 && ent.collapsedPrefixLen <= len(ent.cleanLine) {
			preservedPrefixLen = ent.collapsedPrefixLen
		}
		hasUnknownRelBarrier := false
		for _, br := range ent.quoteBarriersRel {
			if !br.enterLogfmtKnown {
				hasUnknownRelBarrier = true
				break
			}
		}
		if !hasUnknownRelBarrier {
			for _, br := range effEnt.quoteBarriersRel {
				if !br.enterLogfmtKnown {
					hasUnknownRelBarrier = true
					break
				}
			}
		}
		opaqueChainFallback := effEnt.trimmedTail || effEnt.overlapPreserved || effEnt.fromRetained || cPrefTainted[k] || ent.collapsedPrefixLen > 0 || hasUnknownRelBarrier
		verifyTrimmedFullLineChainState := func(candLogfmt bool) (bool, bool) {
			if effPEMOffForChain > 0 || effEnt.overlapPreserved || effEnt.fromRetained || hasUnknownRelBarrier {
				return false, false
			}
			if cPrefUntrusted {
				return false, false
			}
			if !effEnt.trimmedTail && ent.collapsedPrefixLen > 0 && !cPrefTainted[k] {
				return false, false
			}
			mLen := leadingRedactedMarkerLen(rebuiltLines[k])
			barQuoted, barKnown := findKnownBarrierAtPos(rebuiltLineBarriers[k], mLen)
			if mLen == 0 || mLen != len(rebuiltLines[k]) || !barKnown {
				return false, false
			}
			_, _, _, _, _, supProbe, probeExit, probeHasLead, probeLeadRaw := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
				effRawForChain,
				false,
				effEnt.pendBearer,
				effEnt.pendFold,
				effEnt.pendExplicitBearer,
				effEnt.pendExplicitAuthHeaderOnly,
				effEnt.pendExplicitAuthArray,
				effEnt.pendQuote,
				candLogfmt,
				preparedSecrets,
				redactedExporterForms,
				effExtra,
				collapseFromPrev || collapseIntoNext,
				!effEnt.trimmedTail,
			)
			if supProbe || !probeHasLead || len(probeLeadRaw) != chainExtra[0].end || probeExit != barQuoted {
				return false, false
			}
			return probeExit, true
		}
		if !crossChainActive {
			kEntryLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(effEnt.rawLine, effEnt.inPEM, effEnt.pendQuote, effEnt.pendLogfmt, !effEnt.trimmedTail)
			kEntryKnown := !opaqueChainFallback
			if !effPEMClosedForChain || len(chainExtra) == 0 {
				crossChainLogfmt = kEntryLogfmt
				crossChainKnown = kEntryKnown
			} else {
				trailStart := min(len(effRawForChain), chainExtra[len(chainExtra)-1].start)
				if trailStart == 0 && len(chainExtra) == 1 {
					switch {
					case !opaqueChainFallback && effPEMOffForChain == 0 && chainExtra[0].end == len(effRawForChain) &&
						rebuiltHasLeadRaw[k] && rebuiltLeadExitKnown[k] && len(rebuiltLeadRaw[k]) == chainExtra[0].end:
						crossChainLogfmt = rebuiltLeadExitLogfmt[k]
						crossChainKnown = true
					case chainExtra[0].end == len(effRawForChain):
						crossChainLogfmt, crossChainKnown = verifyTrimmedFullLineChainState(kEntryLogfmt)
					default:
						crossChainLogfmt = false
						crossChainKnown = false
					}
				} else {
					atStart := !opaqueChainFallback && effPEMOffForChain == 0 && !ent.inPEM
					crossChainLogfmt, crossChainKnown = computeChainLogfmtBeforeTrailingRedaction(
						rebuiltLines[k], rebuiltLineBarriers[k], effRawForChain, trailStart, preservedPrefixLen,
						kEntryLogfmt, kEntryKnown, atStart, opaqueChainFallback,
						rebuiltHasLeadRaw[k], rebuiltLeadRaw[k], rebuiltLeadExitKnown[k], effEnt.pendQuote,
					)
				}
			}
			crossChainActive = true
		} else if effPEMClosedForChain && len(chainExtra) > 0 {
			if chainExtra[0].start == 0 {
				switch {
				case len(chainExtra) > 1 || chainExtra[len(chainExtra)-1].end < len(effRawForChain):
					gapStart := min(len(effRawForChain), chainExtra[0].end)
					gapEnd := len(effRawForChain)
					if len(chainExtra) > 1 {
						gapEnd = min(len(effRawForChain), chainExtra[len(chainExtra)-1].start)
					}
					if gapEnd > gapStart {
						switch {
						case !crossChainKnown || opaqueChainFallback || effPEMOffForChain > 0 || len(chainExtra) > 2:
							crossChainLogfmt = false
							crossChainKnown = false
						default:
							lineClean := rebuiltLines[k]
							leadMLen := leadingRedactedMarkerLen(lineClean)
							gapCleanEnd := len(lineClean)
							trailingCleanOK := true
							if len(chainExtra) == 2 {
								trailMLen := 0
								if strings.HasSuffix(lineClean, "[REDACTED]") {
									trailMLen = len("[REDACTED]")
								} else if strings.HasSuffix(lineClean, "[REDACTED_PRIVATE_KEY]") {
									trailMLen = len("[REDACTED_PRIVATE_KEY]")
								}
								if trailMLen == 0 || len(lineClean)-trailMLen < leadMLen {
									trailingCleanOK = false
								} else {
									gapCleanEnd = len(lineClean) - trailMLen
								}
							}
							if !trailingCleanOK || leadMLen == 0 || !rebuiltHasLeadRaw[k] || !rebuiltLeadExitKnown[k] || len(rebuiltLeadRaw[k]) != chainExtra[0].end || gapCleanEnd < leadMLen {
								crossChainLogfmt = false
								crossChainKnown = false
							} else {
								curPos := leadMLen
								curQuoted := rebuiltLeadExitLogfmt[k]
								curKnown := rebuiltLeadExitKnown[k]
								for _, br := range rebuiltLineBarriers[k] {
									if br.pos > leadMLen && br.pos <= gapCleanEnd {
										if !br.enterLogfmtKnown {
											curKnown = false
											break
										}
										curPos = br.pos
										curQuoted = br.enterLogfmtQuoted
									}
								}
								rem := lineClean[curPos:gapCleanEnd]
								gapMatchesRaw := lineClean[leadMLen:gapCleanEnd] == effRawForChain[gapStart:gapEnd]
								switch {
								case !curKnown || strings.Contains(rem, "[REDACTED") || !gapMatchesRaw:
									crossChainLogfmt = false
									crossChainKnown = false
								case curPos == leadMLen:
									nextQuoted, ok := stepLogfmtAfterLeadRaw(effRawForChain, effEnt.pendQuote, crossChainLogfmt, !effEnt.trimmedTail, rebuiltLeadRaw[k], rem)
									if !ok {
										crossChainLogfmt = false
										crossChainKnown = false
									} else {
										crossChainLogfmt = nextQuoted
										crossChainKnown = true
									}
								case rem == "":
									crossChainLogfmt = curQuoted
									crossChainKnown = true
								default:
									crossChainLogfmt = stepLogfmtQuotedSlice(rem, curQuoted, false)
									crossChainKnown = true
								}
							}
						}
					} else {
						crossChainLogfmt = false
						crossChainKnown = false
					}
				case !crossChainKnown || effEnt.overlapPreserved || effEnt.fromRetained || hasUnknownRelBarrier || effPEMOffForChain > 0:
					crossChainLogfmt = false
					crossChainKnown = false
				case cPrefUntrusted:
					crossChainLogfmt = false
					crossChainKnown = false
				case !effEnt.trimmedTail && !cPrefTainted[k] && ent.collapsedPrefixLen == 0:
					if !rebuiltHasLeadRaw[k] || !rebuiltLeadExitKnown[k] || len(rebuiltLeadRaw[k]) != chainExtra[0].end {
						crossChainLogfmt = false
						crossChainKnown = false
					} else {
						crossChainLogfmt = rebuiltLeadExitLogfmt[k]
						crossChainKnown = true
					}
				default:
					crossChainLogfmt, crossChainKnown = verifyTrimmedFullLineChainState(crossChainLogfmt)
				}
			} else {
				trailStart := min(len(effRawForChain), chainExtra[len(chainExtra)-1].start)
				atStart := !opaqueChainFallback && effPEMOffForChain == 0 && !ent.inPEM
				crossChainLogfmt, crossChainKnown = computeChainLogfmtBeforeTrailingRedaction(
					rebuiltLines[k], rebuiltLineBarriers[k], effRawForChain, trailStart, preservedPrefixLen,
					crossChainLogfmt, crossChainKnown, atStart, opaqueChainFallback,
					false, "", false, effEnt.pendQuote,
				)
			}
		}
		prevSegLineExitKnown = false
		prevSegLineExitLogfmt = false
	}
	rebuiltContribs := make([]bool, retainedCount)
	rebuiltAppliedSpans := make([][]diagSpan, retainedCount)
	rebuiltAppliedCross := make([]bool, retainedCount)
	for k := range retainedCount {
		ent := allLines[k]
		rebuiltContribs[k] = ent.collapsedPrefixContrib ||
			(!ent.suppress && !ent.collapsedIntoNext && (!isPureRedactedMarker(rebuiltLines[k]) || ent.trimmedTail || ent.collapsedPrefixLen > 0))
		if !ent.collapsedIntoNext {
			if len(extraByLine[k]) > 0 {
				rebuiltAppliedSpans[k] = mergeSortedDiagIntervals(slices.Clone(extraByLine[k]))
			}
			rebuiltAppliedCross[k] = crossesNext[k]
		}
	}

	rebuiltBuf := make([]byte, 0, max(0, segEnd-segStart))
	var rebuiltBarriers []diagQuoteBarrier
	var rebuiltMeta []diagRetainedLineMeta
	rebuiltLineMetaIdx := make([]int, retainedCount)
	for i := range rebuiltLineMetaIdx {
		rebuiltLineMetaIdx[i] = -1
	}
	appendBarrier := func(br diagQuoteBarrier) {
		rebuiltBarriers = appendDiagQuoteBarrierSorted(rebuiltBarriers, br)
	}
	prevCrossed := false
	prevChainHadOpenQuote := false
	spanClosedQuote := false
	prevQuoteBarrier := false
	prevQuoteBarrierKnown := false
	prevQuoteBarrierLogfmt := false
	for k := 0; k < retainedCount; k++ {
		if allLines[k].suppress || allLines[k].collapsedIntoNext {
			if allLines[k].quoteBarrierAfter {
				prevQuoteBarrier = true
				prevQuoteBarrierKnown = allLines[k].quoteBarrierKnown
				prevQuoteBarrierLogfmt = allLines[k].quoteBarrierLogfmt
			}
			if !crossesNext[k] {
				if prevQuoteBarrier {
					appendBarrier(diagQuoteBarrier{
						pos:               len(rebuiltBuf),
						enterLogfmtKnown:  prevQuoteBarrierKnown,
						enterLogfmtQuoted: prevQuoteBarrierLogfmt,
					})
					prevQuoteBarrier = false
					prevQuoteBarrierKnown = false
					prevQuoteBarrierLogfmt = false
				}
				spanClosedQuote = false
				prevChainHadOpenQuote = false
			} else if allLines[k].exitQuote != diagOpenQuoteNone || allLines[k].pendQuote != diagOpenQuoteNone || allLines[k].pendLogfmt || allLines[k].fromRetained || allLines[k].trimmedTail || (allLines[k].overlapPreserved && !isCleanOverlapCollapsedHead(k)) {
				prevChainHadOpenQuote = true
			}
			prevCrossed = prevCrossed && crossesNext[k]
			continue
		}
		effRaw, effPEMOff, effPEMClosed := effectiveNonPEMDiagLine(allLines[k].rawLine, allLines[k].inPEM)
		effExtra := shiftDiagSpansByOffset(extraByLine[k], effPEMOff)
		extraClosedPendQuote := false
		if len(extraByLine[k]) > 0 && (allLines[k].pendQuote != diagOpenQuoteNone || ((prevCrossed || (k > 0 && crossesNext[k-1])) && prevChainHadOpenQuote)) &&
			effPEMClosed &&
			(allLines[k].trimmedTail || !isFreshDiagStructuredRecordLine(effRaw) || !isFreshDiagStructuredRecordLine(rebuiltLines[k])) {
			if len(effExtra) > 0 && allLines[k].pendQuote != diagOpenQuoteNone {
				if cs, ce, ok := pendingQuoteClosedInLine(effRaw, allLines[k].pendQuote); ok && spansCoverRange(effExtra, cs, ce) {
					spanClosedQuote = true
					extraClosedPendQuote = true
				}
			}
			if allLines[k].exitQuote == diagOpenQuoteNone {
				spanClosedQuote = true
			}
		}
		lineClean := rebuiltLines[k]
		barrierAtCollapseEnd := -1
		emittedMidCollapseBarrier := false
		emittedMidCollapseKnown := false
		unknownCollapsedLead := (prevCrossed || (k > 0 && crossesNext[k-1])) && !crossChainLeadKnown[k] && len(effExtra) > 0 && effExtra[0].start == 0
		computeLeadingRedactionBarrierState := func() (known, atLogfmt bool) {
			if unknownCollapsedLead {
				return false, false
			}
			if effPEMClosed &&
				!allLines[k].trimmedTail &&
				!allLines[k].fromRetained &&
				!allLines[k].overlapPreserved &&
				!cPrefTainted[k] &&
				allLines[k].collapsedPrefixLen == 0 &&
				(!prevQuoteBarrier || prevQuoteBarrierKnown) {
				if rebuiltLeadExitKnown[k] {
					return true, rebuiltLeadExitLogfmt[k]
				}
				if crossChainLeadKnown[k] && len(effExtra) > 0 && effExtra[0].start == 0 {
					prefixEnd := max(0, min(len(effRaw), effExtra[0].end))
					entryInLogfmt, _ := computeEffEntryLogfmt(allLines[k].rawLine, allLines[k].inPEM, allLines[k].pendQuote, allLines[k].pendLogfmt)
					return true, computeLineExitLogfmtQuoted(effRaw[:prefixEnd], entryInLogfmt)
				}
			}
			return false, false
		}
		maybeEmitMidCollapseBarrier := func(collapseEnd int) (bool, bool) {
			leadMLen := leadingRedactedMarkerLen(lineClean)
			if collapseEnd <= 0 || leadMLen == 0 || len(lineClean) <= leadMLen {
				return false, false
			}
			if !prevQuoteBarrier && (!spanClosedQuote || (!extraClosedPendQuote && crossesNext[k])) && !unknownCollapsedLead {
				return false, false
			}
			known, atLogfmt := computeLeadingRedactionBarrierState()
			appendBarrier(diagQuoteBarrier{
				pos:               collapseEnd,
				enterLogfmtKnown:  known,
				enterLogfmtQuoted: atLogfmt,
			})
			prevQuoteBarrier = false
			prevQuoteBarrierKnown = false
			prevQuoteBarrierLogfmt = false
			spanClosedQuote = false
			return true, known
		}
		canConsumeLeadingRedaction := allLines[k].collapsedPrefixLen == 0 || cPrefTainted[k]
		leadingRedactedEligible := strings.HasPrefix(lineClean, "[REDACTED]") && canConsumeLeadingRedaction
		if prevCrossed && bytes.HasSuffix(rebuiltBuf, []byte("[REDACTED]\n")) && leadingRedactedEligible {
			// Collapse consecutive full-line spans from one multiline literal across retained lines.
			rebuiltBuf = rebuiltBuf[:len(rebuiltBuf)-1]
			barrierAtCollapseEnd = len(rebuiltBuf)
			emittedMidCollapseBarrier, emittedMidCollapseKnown = maybeEmitMidCollapseBarrier(barrierAtCollapseEnd)
			rebuiltBuf = append(rebuiltBuf, lineClean[len("[REDACTED]"):]...)
			emittedFromLine := false
			emittedFromLineKnown := false
			for _, relBr := range rebuiltLineBarriers[k] {
				allowLineEndBarrier := len(lineClean) > len("[REDACTED]") || !crossesNext[k]
				if relBr.pos > len("[REDACTED]") || (allowLineEndBarrier && relBr.pos == len("[REDACTED]") &&
					((!unknownCollapsedLead && (!emittedMidCollapseBarrier || (!emittedMidCollapseKnown && relBr.enterLogfmtKnown))) ||
						(unknownCollapsedLead && !emittedMidCollapseBarrier && !relBr.enterLogfmtKnown))) {
					appendBarrier(diagQuoteBarrier{
						pos:               barrierAtCollapseEnd + (relBr.pos - len("[REDACTED]")),
						enterLogfmtKnown:  relBr.enterLogfmtKnown,
						enterLogfmtQuoted: relBr.enterLogfmtQuoted,
					})
					if relBr.pos == len("[REDACTED]") {
						emittedFromLine = true
						emittedFromLineKnown = emittedFromLineKnown || relBr.enterLogfmtKnown
					}
				}
			}
			if !crossesNext[k] && len(lineClean) == len("[REDACTED]") && emittedFromLine && emittedFromLineKnown && !emittedMidCollapseBarrier {
				emittedMidCollapseBarrier = true
				emittedMidCollapseKnown = true
				prevQuoteBarrier = false
				prevQuoteBarrierKnown = false
				prevQuoteBarrierLogfmt = false
				spanClosedQuote = false
			}
			if len(rebuiltMeta) > 0 {
				last := &rebuiltMeta[len(rebuiltMeta)-1]
				rebuiltLineMetaIdx[k] = len(rebuiltMeta) - 1
				last.cleanEnd = int32(segStart + len(rebuiltBuf) + 1)
				last.exitQuote = allLines[k].exitQuote
				last.collapsedPrefixLen = int32(barrierAtCollapseEnd - len("[REDACTED]") - (int(last.cleanStart) - segStart))
				if allLines[k].metaMinID > 0 && (last.minID == 0 || allLines[k].metaMinID < last.minID) {
					last.minID = allLines[k].metaMinID
				}
				if allLines[k].metaMaxID > last.maxID {
					last.maxID = allLines[k].metaMaxID
				}
			}
		} else {
			lineBufStart := len(rebuiltBuf)
			leadMLen := leadingRedactedMarkerLen(lineClean)
			if canConsumeLeadingRedaction && leadMLen > 0 {
				barrierAtCollapseEnd = len(rebuiltBuf) + leadMLen
				emittedMidCollapseBarrier, emittedMidCollapseKnown = maybeEmitMidCollapseBarrier(barrierAtCollapseEnd)
			}
			emittedStartBarrier := false
			emittedStartKnown := false
			if !emittedMidCollapseBarrier && (prevQuoteBarrier || spanClosedQuote) {
				if canConsumeLeadingRedaction && leadMLen > 0 {
					if len(effExtra) > 0 && effExtra[0].start == 0 {
						known, atLogfmt := computeLeadingRedactionBarrierState()
						appendBarrier(diagQuoteBarrier{
							pos:               lineBufStart + leadMLen,
							enterLogfmtKnown:  known,
							enterLogfmtQuoted: atLogfmt,
						})
						emittedStartBarrier = true
					} else if allLines[k].exitQuote != diagOpenQuoteNone {
						emittedStartKnown = prevQuoteBarrier && prevQuoteBarrierKnown
						appendBarrier(diagQuoteBarrier{
							pos:               lineBufStart,
							enterLogfmtKnown:  emittedStartKnown,
							enterLogfmtQuoted: prevQuoteBarrier && prevQuoteBarrierLogfmt,
						})
						emittedStartBarrier = true
					}
				} else {
					emittedStartKnown = prevQuoteBarrier && prevQuoteBarrierKnown
					appendBarrier(diagQuoteBarrier{
						pos:               lineBufStart,
						enterLogfmtKnown:  emittedStartKnown,
						enterLogfmtQuoted: prevQuoteBarrier && prevQuoteBarrierLogfmt,
					})
					emittedStartBarrier = true
				}
				if emittedStartBarrier {
					prevQuoteBarrier = false
					prevQuoteBarrierKnown = false
					prevQuoteBarrierLogfmt = false
					spanClosedQuote = false
				}
			}
			rebuiltBuf = append(rebuiltBuf, lineClean...)
			skipLineStartCross := k > 0 && crossesNext[k-1] && canConsumeLeadingRedaction && (strings.HasPrefix(lineClean, "[REDACTED]") || strings.HasPrefix(lineClean, "[REDACTED_PRIVATE_KEY]"))
			for _, relBr := range rebuiltLineBarriers[k] {
				if relBr.pos >= 0 && relBr.pos <= len(lineClean) {
					if relBr.pos == 0 && skipLineStartCross {
						continue
					}
					absPos := lineBufStart + relBr.pos
					if emittedMidCollapseBarrier && absPos == barrierAtCollapseEnd && (emittedMidCollapseKnown || unknownCollapsedLead || !relBr.enterLogfmtKnown) {
						continue
					}
					if unknownCollapsedLead && leadMLen > 0 && absPos == lineBufStart+leadMLen {
						relBr.enterLogfmtKnown = false
						relBr.enterLogfmtQuoted = false
					}
					if emittedStartBarrier && absPos == lineBufStart && emittedStartKnown && !relBr.enterLogfmtKnown {
						continue
					}
					appendBarrier(diagQuoteBarrier{
						pos:               absPos,
						enterLogfmtKnown:  relBr.enterLogfmtKnown,
						enterLogfmtQuoted: relBr.enterLogfmtQuoted,
					})
				}
			}
			rebuiltLineMetaIdx[k] = len(rebuiltMeta)
			metaCPrefLen := 0
			if cPrefCleanLen[k] > 0 && len(lineClean) >= cPrefCleanLen[k] {
				metaCPrefLen = cPrefCleanLen[k]
			} else if !cPrefTainted[k] &&
				allLines[k].collapsedPrefixLen > 0 &&
				len(lineClean) >= allLines[k].collapsedPrefixLen &&
				len(allLines[k].cleanLine) >= allLines[k].collapsedPrefixLen &&
				lineClean[:allLines[k].collapsedPrefixLen] == allLines[k].cleanLine[:allLines[k].collapsedPrefixLen] {
				metaCPrefLen = allLines[k].collapsedPrefixLen
			}
			rebuiltMeta = append(rebuiltMeta, diagRetainedLineMeta{
				cleanStart:         int32(segStart + lineBufStart),
				cleanEnd:           int32(segStart + len(rebuiltBuf) + 1),
				minID:              allLines[k].metaMinID,
				maxID:              allLines[k].metaMaxID,
				inPEM:              allLines[k].inPEM,
				pendQuote:          allLines[k].pendQuote,
				exitQuote:          allLines[k].exitQuote,
				collapsedPrefixLen: int32(metaCPrefLen),
			})
		}
		rebuiltBuf = append(rebuiltBuf, '\n')
		if !crossesNext[k] {
			switch {
			case allLines[k].quoteBarrierAfter:
				known := allLines[k].quoteBarrierKnown && !cPrefUntrustedByLine[k] && !unknownCollapsedLead
				quoted := known && allLines[k].quoteBarrierLogfmt
				appendBarrier(diagQuoteBarrier{
					pos:               len(rebuiltBuf),
					enterLogfmtKnown:  known,
					enterLogfmtQuoted: quoted,
				})
			case !emittedMidCollapseBarrier && (prevQuoteBarrier || spanClosedQuote) && allLines[k].exitQuote == diagOpenQuoteNone:
				known, atLogfmt := computeLeadingRedactionBarrierState()
				mLen := leadingRedactedMarkerLen(lineClean)
				useLeadExitBarrier := canConsumeLeadingRedaction && mLen > 0 && mLen == len(lineClean) && len(effExtra) > 0 && effExtra[0].start == 0
				if !useLeadExitBarrier {
					known = effPEMClosed &&
						!allLines[k].trimmedTail &&
						!allLines[k].fromRetained &&
						!allLines[k].overlapPreserved &&
						!cPrefTainted[k] &&
						allLines[k].collapsedPrefixLen == 0 &&
						(!prevQuoteBarrier || prevQuoteBarrierKnown) &&
						(len(effExtra) == 0 || effExtra[0].start > 0 || crossChainLeadKnown[k])
					atLogfmt = false
					if known {
						entryInLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(allLines[k].rawLine, allLines[k].inPEM, allLines[k].pendQuote, allLines[k].pendLogfmt, !allLines[k].trimmedTail)
						atLogfmt = computeLineExitLogfmtQuoted(effRaw, entryInLogfmt)
					}
				}
				appendBarrier(diagQuoteBarrier{
					pos:               len(rebuiltBuf),
					enterLogfmtKnown:  known,
					enterLogfmtQuoted: atLogfmt,
				})
			case !emittedMidCollapseBarrier && canConsumeLeadingRedaction && unknownCollapsedLead &&
				(prevChainHadOpenQuote || allLines[k].pendQuote != diagOpenQuoteNone || allLines[k].exitQuote != diagOpenQuoteNone || allLines[k].pendLogfmt || segEntryInLogfmt || allLines[k].fromRetained || allLines[k].trimmedTail):
				appendBarrier(diagQuoteBarrier{
					pos:               len(rebuiltBuf),
					enterLogfmtKnown:  false,
					enterLogfmtQuoted: false,
				})
			}
			prevQuoteBarrier = false
			prevQuoteBarrierKnown = false
			prevQuoteBarrierLogfmt = false
			spanClosedQuote = false
			prevChainHadOpenQuote = false
		} else {
			if allLines[k].exitQuote != diagOpenQuoteNone || allLines[k].pendQuote != diagOpenQuoteNone || allLines[k].pendLogfmt || allLines[k].fromRetained || allLines[k].trimmedTail || allLines[k].overlapPreserved {
				prevChainHadOpenQuote = true
			}
			if allLines[k].quoteBarrierAfter {
				prevQuoteBarrier = true
				prevQuoteBarrierKnown = allLines[k].quoteBarrierKnown && !cPrefUntrustedByLine[k] && !unknownCollapsedLead
				prevQuoteBarrierLogfmt = prevQuoteBarrierKnown && allLines[k].quoteBarrierLogfmt
			}
		}
		prevCrossed = crossesNext[k]
	}
	var outStr string
	var rebuiltStr string
	if len(rebuiltBuf) > 0 {
		rebuiltStr = string(rebuiltBuf)
		rebuiltBarriers = injectSingleLineQuoteSecretUnknownBarriers(rebuiltStr, rebuiltBarriers, segEntryInLogfmt, preparedSecrets, singlePreparedSecrets, redactedExporterForms)
		outStr, rebuiltBarriers, rebuiltMeta, rebuiltLineMetaIdx = sanitizeRetainedSegmentWithTypedQuoteBarriersAndMeta(
			rebuiltStr,
			rebuiltBarriers,
			segStart,
			rebuiltMeta,
			rebuiltLineMetaIdx,
			segEntryInLogfmt,
			preparedSecrets,
			redactedExporterForms,
		)
		curExitKnown := segStart == 0
		curExitQuoted := curExitKnown && segEntryInLogfmt
		rbIdx := 0
		for i := range rebuiltMeta {
			relStart := int(rebuiltMeta[i].cleanStart) - segStart
			relEnd := int(rebuiltMeta[i].cleanEnd) - segStart
			hasLineBarrier := false
			for rbIdx < len(rebuiltBarriers) && rebuiltBarriers[rbIdx].pos < relStart {
				rbIdx++
			}
			for rbIdx < len(rebuiltBarriers) && rebuiltBarriers[rbIdx].pos <= relEnd {
				hasLineBarrier = true
				rbIdx++
			}
			if curExitKnown && relStart >= 0 && relEnd <= len(outStr) && relEnd > relStart &&
				!rebuiltMeta[i].inPEM && rebuiltMeta[i].pendQuote == diagOpenQuoteNone && rebuiltMeta[i].exitQuote == diagOpenQuoteNone &&
				!hasLineBarrier {
				lineBody := strings.TrimSuffix(outStr[relStart:relEnd], "\n")
				if !strings.Contains(lineBody, "[REDACTED") {
					curExitQuoted = stepLogfmtQuotedSlice(lineBody, curExitQuoted, true)
					rebuiltMeta[i].exitLogfmtKnown = true
					rebuiltMeta[i].exitLogfmt = curExitQuoted
					continue
				}
			}
			curExitKnown = false
			curExitQuoted = false
		}
	}
	if !hasPending {
		return outStr, pendingClean, false, false, rebuiltBarriers, rebuiltMeta, lastMatchedSegIdx, rebuiltLineMetaIdx, diagPendingCollapseMeta{
			collapsedContribs:     rebuiltContribs,
			collapsedAppliedSpans: rebuiltAppliedSpans,
			collapsedAppliedCross: rebuiltAppliedCross,
			segLineAllIdx:         segLineAllIdx,
		}
	}
	pendingIdx := retainedCount
	pendingOut := rebuiltLines[pendingIdx]
	crossFromRetained := prevCrossed && strings.HasSuffix(outStr, "[REDACTED]\n") && strings.HasPrefix(pendingOut, "[REDACTED]")
	pendCollapse := diagPendingCollapseMeta{
		collapsedContribs:     rebuiltContribs,
		collapsedAppliedSpans: rebuiltAppliedSpans,
		collapsedAppliedCross: rebuiltAppliedCross,
		segLineAllIdx:         segLineAllIdx,
	}
	if prevQuoteBarrier || spanClosedQuote {
		pendCollapse.prevBarrier = true
		pendCollapse.prevBarrierKnown = !prevQuoteBarrier || prevQuoteBarrierKnown
		pendCollapse.prevBarrierLogfmt = prevQuoteBarrier && prevQuoteBarrierLogfmt
		pendCollapse.prevBarrierFromAfter = prevQuoteBarrier
	}
	if segEndsUnknownAtEOF(outStr, rebuiltBarriers) {
		pendCollapse.prevBarrier = true
		pendCollapse.prevBarrierKnown = false
		pendCollapse.prevBarrierLogfmt = false
		pendCollapse.prevBarrierFromAfter = false
		if !crossFromRetained && len(extraByLine[pendingIdx]) == 0 &&
			!allLines[pendingIdx].inPEM && !allLines[pendingIdx].suppress &&
			!allLines[pendingIdx].pendBearer && !allLines[pendingIdx].pendFold &&
			allLines[pendingIdx].pendQuote == diagOpenQuoteNone {
			if sanPending, ok := reSanitizePendingAfterUnknownEOF(pendingRaw, preparedSecrets, redactedExporterForms); ok {
				pendingOut = sanPending
			}
		}
	}
	if len(extraByLine[pendingIdx]) > 0 {
		pendEffRaw, pendPEMOff, pendPEMClosed := effectiveNonPEMDiagLine(allLines[pendingIdx].rawLine, allLines[pendingIdx].inPEM)
		if pendPEMClosed {
			pendEffExtra := shiftDiagSpansByOffset(extraByLine[pendingIdx], pendPEMOff)
			if len(pendEffExtra) > 0 {
				if pendEffExtra[0].start == 0 {
					pendCollapse.extraStartZeroEnd = pendEffExtra[0].end + pendPEMOff
				}
				if cs, ce, ok := pendingQuoteClosedInLine(pendEffRaw, allLines[pendingIdx].pendQuote); ok && spansCoverRange(pendEffExtra, cs, ce) {
					pendCollapse.extraClosedPendQuote = true
				}
			}
		} else if extraByLine[pendingIdx][0].start == 0 {
			pendCollapse.extraStartZeroEnd = extraByLine[pendingIdx][0].end
		}
	}
	return outStr, pendingOut, true, crossFromRetained, rebuiltBarriers, rebuiltMeta, lastMatchedSegIdx, rebuiltLineMetaIdx, pendCollapse
}

func splitDiagLinesKeepNL(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		return lines[:len(lines)-1]
	}
	return lines
}

func isPureRedactedMarker(s string) bool {
	return s == "[REDACTED]" || s == "[REDACTED_PRIVATE_KEY]"
}

func matchesCrossOmittedFirstLineOut(candOut, rawTarget, sanitTarget string) bool {
	if strings.HasSuffix(candOut, rawTarget) {
		return true
	}
	if sanitTarget != "" && sanitTarget != rawTarget && strings.HasSuffix(candOut, sanitTarget) {
		return !isPureRedactedMarker(sanitTarget) || candOut == sanitTarget || !isASCIIWordByte(candOut[len(candOut)-len(sanitTarget)-1])
	}
	return false
}

func matchesCrossOmittedLastLineOut(candOut, rawTarget, sanitTarget string) bool {
	if strings.HasPrefix(candOut, rawTarget) {
		return true
	}
	return sanitTarget != "" && sanitTarget != rawTarget && strings.HasPrefix(candOut, sanitTarget)
}

func matchesCrossOmittedExactLineOut(candOut, rawTarget, sanitTarget string) bool {
	return candOut == rawTarget || (sanitTarget != "" && sanitTarget != rawTarget && candOut == sanitTarget)
}

func appendCrossOmittedSpan(segOut string, spans []diagSpan, start, end int) []diagSpan {
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}
	if end > len(segOut) {
		end = len(segOut)
	}
	const marker = "[REDACTED]"
	if start >= len(marker) && segOut[start-len(marker):start] == marker {
		start -= len(marker)
	}
	if end+len(marker) <= len(segOut) && segOut[end:end+len(marker)] == marker {
		end += len(marker)
	}
	return append(spans, diagSpan{start: start, end: end, kind: diagSpanCred, repl: marker})
}

func safeCrossOmittedFirstMatchStart(
	candRaw string,
	ent diagRawLineEntry,
	hasRawEnt bool,
	pre diagPreMatchedEntry,
	firstClean, spec0, sanit0 string,
	preparedSecrets, redactedExporterForms []string,
) int {
	if spec0 == "" {
		return len(firstClean)
	}
	if strings.HasSuffix(firstClean, spec0) {
		return len(firstClean) - len(spec0)
	}
	if sanit0 != "" && sanit0 != spec0 && strings.HasSuffix(firstClean, sanit0) {
		return len(firstClean) - len(sanit0)
	}
	hasSafe := pre.hasSafePrefix
	safePrefix := pre.safeCleanPrefix
	if !hasSafe && hasRawEnt && !ent.trimmedTail && !ent.suppress && !ent.overlapPreserved && !ent.collapsedIntoNext {
		hasSafe, safePrefix = computeFirstLineSafePrefix(
			candRaw, ent.inPEM, ent.pendBearer, ent.pendFold, ent.pendQuote, ent.pendLogfmt,
			spec0, preparedSecrets, redactedExporterForms,
		)
	}
	if hasSafe && strings.HasPrefix(firstClean, safePrefix) {
		rem := firstClean[len(safePrefix):]
		switch rem {
		case "[REDACTED]", "[REDACTED_PRIVATE_KEY]":
			return len(safePrefix)
		case "":
			if strings.HasSuffix(safePrefix, "[REDACTED]") {
				return len(safePrefix) - len("[REDACTED]")
			}
			if strings.HasSuffix(safePrefix, "[REDACTED_PRIVATE_KEY]") {
				return len(safePrefix) - len("[REDACTED_PRIVATE_KEY]")
			}
		}
	}
	return 0
}

func findSegMetaIdxForTargetID(meta []diagRetainedLineMeta, targetID int32) int {
	if len(meta) == 0 || targetID <= 0 {
		return -1
	}
	lo, hi := 0, len(meta)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if meta[mid].maxID >= targetID {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

func applyOverlongCrossOmittedRedactions(
	segOuts []string,
	segRaws [][]diagRawLineEntry,
	segMetas [][]diagRetainedLineMeta,
	omittedMarkers []diagOmittedRange,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	curSegID int,
	specs []overlongMultilineSpec,
	preparedSecrets, redactedExporterForms []string,
) ([]string, string) {
	if len(specs) == 0 || len(omittedMarkers) == 0 {
		return segOuts, pendingClean
	}
	type segMatchEdit struct {
		segIdx          int
		lineCount       int
		partialLast     bool
		lastPrefix      string
		lastSanitPrefix string
		rawLastMatched  bool
		rawLastLine     string
	}
	type segLineSliceInfo struct {
		loaded  bool
		lines   []string
		offsets []int
	}
	segInfo := make([]segLineSliceInfo, len(segOuts))
	loadSegLines := func(s int) ([]string, []int) {
		if !segInfo[s].loaded {
			segInfo[s].loaded = true
			lines := splitDiagLinesKeepNL(segOuts[s])
			offsets := make([]int, len(lines))
			off := 0
			for idx, ln := range lines {
				offsets[idx] = off
				off += len(ln)
			}
			segInfo[s].lines = lines
			segInfo[s].offsets = offsets
		}
		return segInfo[s].lines, segInfo[s].offsets
	}
	specSanitAt := func(spec overlongMultilineSpec, idx int) string {
		if idx >= 0 && idx < len(spec.sanitLines) {
			return spec.sanitLines[idx]
		}
		return ""
	}
	diagMarkerPreMatched := func(m diagOmittedRange, specIdx, kFirst int) (diagPreMatchedEntry, bool) {
		if specIdx >= 0 && specIdx < len(m.preMatched) && kFirst >= 0 && kFirst < len(m.preMatched[specIdx]) && m.preMatched[specIdx][kFirst].matched {
			return m.preMatched[specIdx][kFirst], true
		}
		return diagPreMatchedEntry{}, false
	}
	segSpans := make([][]diagSpan, len(segOuts))
	pendingKeepFrom := -1
	pendingLine := strings.TrimSuffix(pendingRaw, "\r")
	for specListIdx, spec := range specs {
		L := len(spec.lines)
		if L < 2 {
			continue
		}
		for mStart := 0; mStart < len(omittedMarkers); mStart++ {
			for kFirst := 0; kFirst < L; kFirst++ {
				patID := spec.linePatIDs[kFirst]
				if !diagResultMatchesAt(omittedMarkers[mStart].omittedCross, kFirst, L, patID) {
					continue
				}
				// Verify all lines before kFirst back into segment mStart against original rawLines,
				// pre-omission snapshots (for evicted segRaws[mStart]), or un-mutated segOuts.
				matchedBefore := true
				segBeforeLinesToRedact := 0
				var preEntry diagPreMatchedEntry
				var hasFirstRawEnt bool
				var firstRawEnt diagRawLineEntry
				var targetFirstMetaID int32
				if kFirst > 0 {
					rawList := segRaws[mStart]
					if entPre, ok := diagMarkerPreMatched(omittedMarkers[mStart], specListIdx, kFirst); ok {
						preEntry = entPre
						targetFirstMetaID = entPre.firstMetaID
						if rIdx := len(rawList) - kFirst; rIdx >= 0 && rawList[rIdx].metaID == targetFirstMetaID {
							hasFirstRawEnt = true
							firstRawEnt = rawList[rIdx]
						}
					} else {
						for off := 1; off <= kFirst; off++ {
							specIdx := kFirst - off
							target := spec.lines[specIdx]
							sanitTarget := specSanitAt(spec, specIdx)
							rIdx := len(rawList) - off
							if rIdx >= 0 && (rIdx != 0 || !rawList[0].trimmedTail || (off == kFirst && len(rawList[0].rawLine) >= len(target))) {
								candRaw := rawList[rIdx].rawLine
								if off == kFirst {
									if !strings.HasSuffix(candRaw, target) {
										matchedBefore = false
										break
									}
									hasFirstRawEnt = true
									firstRawEnt = rawList[rIdx]
									targetFirstMetaID = rawList[rIdx].metaID
								} else if candRaw != target {
									matchedBefore = false
									break
								}
								continue
							}
							ol, _ := loadSegLines(mStart)
							oIdx := len(ol) - off
							if oIdx < 0 {
								matchedBefore = false
								break
							}
							candOut := strings.TrimSuffix(ol[oIdx], "\n")
							if off == kFirst {
								if !matchesCrossOmittedFirstLineOut(candOut, target, sanitTarget) {
									matchedBefore = false
									break
								}
							} else if !matchesCrossOmittedExactLineOut(candOut, target, sanitTarget) {
								matchedBefore = false
								break
							}
						}
					}
					if matchedBefore {
						segBeforeLinesToRedact = kFirst
					}
				}
				if !matchedBefore {
					continue
				}

				// Match lines after kFirst across subsequent omitted markers and/or un-mutated segOutputs.
				mEnd := mStart
				k := kFirst + 1
				consumedSeg := -1
				var segEdits []segMatchEdit
				tailPendingMatched := false
				for k < L {
					nextM := mEnd + 1
					mustUseMarker := spec.linePatIDs[k] >= 0 &&
						(len(spec.lines[k]) > collectorMaxPendingDiagLineBytes ||
							consumedSeg == nextM ||
							(nextM < len(omittedMarkers) && len(segRaws[nextM]) == 0 && segOuts[nextM] == ""))
					if mustUseMarker {
						if nextM >= len(omittedMarkers) {
							break
						}
						if consumedSeg != nextM && (len(segRaws[nextM]) > 0 || segOuts[nextM] != "") {
							break
						}
						pid := spec.linePatIDs[k]
						if !diagResultMatchesAt(omittedMarkers[nextM].omittedCross, k, L, pid) {
							break
						}
						mEnd = nextM
						consumedSeg = -1
						k++
						continue
					}
					nextSeg := mEnd + 1
					if consumedSeg == nextSeg || nextSeg >= len(segOuts) || len(spec.lines[k]) > collectorMaxPendingDiagLineBytes {
						break
					}
					rawList := segRaws[nextSeg]
					segStartOffset := omittedMarkers[nextSeg-1].end
					useRawList := len(rawList) > 0 && !rawList[0].trimmedTail && rawList[0].cleanStart == segStartOffset
					var outLines []string
					var lineCount int
					if useRawList {
						lineCount = len(rawList)
					} else if segOuts[nextSeg] != "" {
						outLines, _ = loadSegLines(nextSeg)
						lineCount = len(outLines)
					}
					if lineCount == 0 {
						if hasPending && nextSeg == curSegID && k == L-1 &&
							(strings.HasPrefix(pendingLine, spec.lines[k]) ||
								(pendingClean != "" && matchesCrossOmittedLastLineOut(pendingClean, spec.lines[k], specSanitAt(spec, k)))) {
							tailPendingMatched = true
							k = L
						}
						break
					}
					matchedRun := true
					partialLast := false
					rawLastMatched := false
					rawLastLine := ""
					idx := 0
					for k < L && idx < lineCount {
						if len(spec.lines[k]) > collectorMaxPendingDiagLineBytes {
							break
						}
						target := spec.lines[k]
						sanitTarget := specSanitAt(spec, k)
						if useRawList {
							candRaw := rawList[idx].rawLine
							if k == L-1 {
								if strings.HasPrefix(candRaw, target) {
									partialLast = true
									rawLastMatched = true
									rawLastLine = candRaw
									idx++
									k = L
								} else {
									matchedRun = false
								}
								break
							}
							if candRaw != target {
								matchedRun = false
								break
							}
						} else {
							candOut := strings.TrimSuffix(outLines[idx], "\n")
							if k == L-1 {
								if matchesCrossOmittedLastLineOut(candOut, target, sanitTarget) {
									partialLast = true
									idx++
									k = L
								} else {
									matchedRun = false
								}
								break
							}
							if !matchesCrossOmittedExactLineOut(candOut, target, sanitTarget) {
								matchedRun = false
								break
							}
						}
						idx++
						k++
					}
					if !matchedRun {
						break
					}
					if partialLast {
						segEdits = append(segEdits, segMatchEdit{
							segIdx:          nextSeg,
							lineCount:       idx,
							partialLast:     true,
							lastPrefix:      spec.lines[L-1],
							lastSanitPrefix: specSanitAt(spec, L-1),
							rawLastMatched:  rawLastMatched,
							rawLastLine:     rawLastLine,
						})
						break
					}
					if k == L {
						break
					}
					if spec.linePatIDs[k] >= 0 && (len(spec.lines[k]) > collectorMaxPendingDiagLineBytes || (idx == lineCount && nextSeg < len(omittedMarkers))) {
						if idx != lineCount {
							break
						}
						if idx > 0 {
							segEdits = append(segEdits, segMatchEdit{
								segIdx:    nextSeg,
								lineCount: idx,
							})
						}
						consumedSeg = nextSeg
						continue
					}
					// k < L and non-overlong: ran out of lines in nextSeg; check trailing pending line.
					if idx > 0 {
						segEdits = append(segEdits, segMatchEdit{
							segIdx:    nextSeg,
							lineCount: idx,
						})
					}
					if hasPending && nextSeg == curSegID && k == L-1 &&
						(strings.HasPrefix(pendingLine, spec.lines[k]) ||
							(pendingClean != "" && matchesCrossOmittedLastLineOut(pendingClean, spec.lines[k], specSanitAt(spec, k)))) {
						tailPendingMatched = true
						k = L
					}
					break
				}
				if k != L {
					continue
				}

				if segBeforeLinesToRedact > 1 || (segBeforeLinesToRedact == 1 && spec.lines[0] != "") {
					ol, offsets := loadSegLines(mStart)
					if len(ol) > 0 {
						firstIdx := -1
						skipFirstSafePrefix := false
						switch {
						case targetFirstMetaID > 0 && mStart < len(segMetas) && len(segMetas[mStart]) == len(ol):
							idx := findSegMetaIdxForTargetID(segMetas[mStart], targetFirstMetaID)
							if idx >= 0 && idx < len(ol) {
								firstIdx = idx
								m := segMetas[mStart][idx]
								if m.minID > targetFirstMetaID || m.maxID > targetFirstMetaID {
									skipFirstSafePrefix = true
								}
							}
						case targetFirstMetaID <= 0 || (!hasFirstRawEnt && !preEntry.matched) || mStart >= len(segMetas) || len(segMetas[mStart]) != len(ol):
							firstIdx = max(0, len(ol)-segBeforeLinesToRedact)
							skipFirstSafePrefix = true
						}
						if firstIdx >= 0 && firstIdx < len(ol) {
							lastIdx := len(ol) - 1
							firstClean := strings.TrimSuffix(ol[firstIdx], "\n")
							lastClean := strings.TrimSuffix(ol[lastIdx], "\n")
							matchStart := 0
							if !skipFirstSafePrefix {
								sanit0 := specSanitAt(spec, 0)
								candRaw := ""
								if hasFirstRawEnt {
									candRaw = firstRawEnt.rawLine
								}
								matchStart = safeCrossOmittedFirstMatchStart(
									candRaw, firstRawEnt, hasFirstRawEnt, preEntry,
									firstClean, spec.lines[0], sanit0,
									preparedSecrets, redactedExporterForms,
								)
							}
							segSpans[mStart] = appendCrossOmittedSpan(
								segOuts[mStart], segSpans[mStart],
								offsets[firstIdx]+matchStart,
								offsets[lastIdx]+len(lastClean),
							)
						}
					}
				}
				for _, edit := range segEdits {
					s := edit.segIdx
					ol, offsets := loadSegLines(s)
					if len(ol) == 0 || edit.lineCount <= 0 {
						continue
					}
					lastIdx := min(len(ol), edit.lineCount) - 1
					lastClean := strings.TrimSuffix(ol[lastIdx], "\n")
					matchEnd := len(lastClean)
					if edit.partialLast {
						switch {
						case edit.lastPrefix == "":
							matchEnd = 0
						case strings.HasPrefix(lastClean, edit.lastPrefix):
							matchEnd = len(edit.lastPrefix)
						case edit.lastSanitPrefix != "" && edit.lastSanitPrefix != edit.lastPrefix && strings.HasPrefix(lastClean, edit.lastSanitPrefix):
							matchEnd = len(edit.lastSanitPrefix)
						case edit.rawLastMatched && len(edit.rawLastLine) >= len(edit.lastPrefix) &&
							len(lastClean) == len("[REDACTED]")+(len(edit.rawLastLine)-len(edit.lastPrefix)) &&
							strings.HasPrefix(lastClean, "[REDACTED]") &&
							strings.HasSuffix(lastClean, edit.rawLastLine[len(edit.lastPrefix):]):
							matchEnd = len("[REDACTED]")
						}
					}
					segSpans[s] = appendCrossOmittedSpan(
						segOuts[s], segSpans[s],
						offsets[0],
						offsets[lastIdx]+matchEnd,
					)
				}
				if tailPendingMatched && pendingClean != "" {
					keepFrom := len(pendingClean)
					sanitLast := specSanitAt(spec, L-1)
					switch {
					case spec.lines[L-1] == "":
						keepFrom = 0
					case strings.HasPrefix(pendingClean, spec.lines[L-1]):
						keepFrom = len(spec.lines[L-1])
					case sanitLast != "" && sanitLast != spec.lines[L-1] && strings.HasPrefix(pendingClean, sanitLast):
						keepFrom = len(sanitLast)
					case strings.HasPrefix(pendingLine, spec.lines[L-1]) &&
						len(pendingClean) == len("[REDACTED]")+(len(pendingLine)-len(spec.lines[L-1])) &&
						strings.HasPrefix(pendingClean, "[REDACTED]") &&
						strings.HasSuffix(pendingClean, pendingLine[len(spec.lines[L-1]):]):
						keepFrom = len("[REDACTED]")
					}
					if keepFrom > pendingKeepFrom {
						pendingKeepFrom = keepFrom
					}
				}
			}
		}
	}
	for s, spans := range segSpans {
		if len(spans) > 0 {
			segOuts[s] = applyDiagRedactionSpans(segOuts[s], spans)
		}
	}
	if pendingKeepFrom >= 0 && pendingClean != "" {
		if pendingKeepFrom <= len(pendingClean) && strings.HasPrefix(pendingClean[pendingKeepFrom:], "[REDACTED]") {
			pendingKeepFrom += len("[REDACTED]")
		}
		pendingClean = "[REDACTED]" + pendingClean[pendingKeepFrom:]
	}
	return segOuts, pendingClean
}

func (b *boundedDiagBuffer) String() string {
	b.mu.Lock()
	retainedRaw := b.retained.String()
	pendingRaw := b.pending.String()
	dropping := b.droppingLine
	droppingSawPEM := b.droppedLineSawPEM
	inPEMBlock := b.inPEMKeyBlock
	pendingBearer := b.pendingBearer
	pendingBearerFold := b.pendingBearerFold
	pendingBearerFoldMin := b.pendingBearerFoldMin
	pendingShortFold := slices.Clone(b.pendingShortFold)
	pendingExplicitBearer := b.pendingExplicitBearer
	pendingExplicitAuthHeaderOnly := b.pendingExplicitAuthHeaderOnly
	pendingExplicitAuthArray := b.pendingExplicitAuthArray
	pendingQuotedSecret := b.pendingQuotedSecret
	pendingLogfmtQuoted := b.pendingLogfmtQuoted
	omittedMarkers := slices.Clone(b.omittedMarkers)
	quoteBarriers := slices.Clone(b.quoteBarriers)
	retainedMeta := slices.Clone(b.retainedMeta)
	rawLines := slices.Clone(b.rawLines)
	curSegID := b.curSegID
	truncated := b.truncated
	var overlongTrackerCopy overlongBearerTracker
	if !truncated && dropping && len(pendingShortFold) > 0 {
		overlongTrackerCopy = b.overlongTracker
	}
	preparedSecrets := b.preparedSecrets
	multilineSecrets := b.multilineSecrets
	multilineHasOmitted := b.multilineHasOmittedMarker
	overlongMLSpecs := b.overlongMLSpecs
	redactedExporterForms := b.redactedExporterForms
	b.mu.Unlock()

	hasPendingLine := !truncated && !dropping && pendingRaw != ""
	var pendingClean string
	var pendingSuppress bool
	var pendingResolvedShortFold bool
	if hasPendingLine {
		pendingTrim := strings.TrimSuffix(pendingRaw, "\r")
		pendingBearerSpans := collectPendingExplicitBearerSpansWithAuthArray(
			pendingTrim, inPEMBlock, pendingBearer, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray, pendingQuotedSecret,
		)
		pendingClean, _, _, _, _, _, _, pendingResolvedShortFold, _, pendingSuppress, _, _, _ = sanitizePEMLineWithExplicitFoldMinOpts(
			pendingTrim,
			inPEMBlock, pendingBearer, pendingBearerFold, pendingBearerFoldMin, false, false, pendingAuthArrayState{},
			pendingQuotedSecret, pendingLogfmtQuoted,
			preparedSecrets, redactedExporterForms, pendingBearerSpans,
			false, true, true, true,
		)
	} else if !truncated && dropping && len(pendingShortFold) > 0 {
		overlongTrackerCopy.feed(nil, true)
		if overlongTrackerCopy.startFoldCompletedEligible() {
			pendingResolvedShortFold = true
		}
	}
	pendingCrossed := false

	rawCursor := 0
	takeSegRawLines := func(targetSegID int) []diagRawLineEntry {
		for rawCursor < len(rawLines) && rawLines[rawCursor].segID < targetSegID {
			rawCursor++
		}
		start := rawCursor
		for rawCursor < len(rawLines) && rawLines[rawCursor].segID == targetSegID {
			rawCursor++
		}
		return rawLines[start:rawCursor]
	}

	var out strings.Builder
	if retainedRaw != "" || (hasPendingLine && len(multilineSecrets) > 0) {
		needSegSlice := len(overlongMLSpecs) > 0 && len(omittedMarkers) > 0
		needSegMeta := needSegSlice || (pendingResolvedShortFold && len(pendingShortFold) > 0)
		var segOuts []string
		var segRaws [][]diagRawLineEntry
		var segMetas [][]diagRetainedLineMeta
		var markerStrs []string
		if needSegSlice {
			segOuts = make([]string, len(omittedMarkers)+1)
			segRaws = make([][]diagRawLineEntry, len(omittedMarkers)+1)
			segMetas = make([][]diagRetainedLineMeta, len(omittedMarkers)+1)
			markerStrs = make([]string, len(omittedMarkers))
		}
		pos := 0
		segID := 0
		segEntryInLogfmt := false
		for i, m := range omittedMarkers {
			segRaw := takeSegRawLines(segID)
			var segOut string
			var segMeta []diagRetainedLineMeta
			if (m.start > pos && m.start <= len(retainedRaw)) || len(segRaw) > 0 {
				if needSegMeta {
					segOut, _, _, _, _, segMeta, _, _ = sanitizeSegmentWithMultilineRecoveryDetailed(
						retainedRaw, pos, m.start, segRaw, segEntryInLogfmt,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
					)
					if pendingResolvedShortFold && len(pendingShortFold) > 0 && segOut != "" {
						segOut, segMeta = applyResolvedShortFoldToTailSegOut(segOut, pos, segMeta, pendingShortFold)
					}
				} else {
					segOut, _, _, _ = sanitizeSegmentWithMultilineRecovery(
						retainedRaw, pos, m.start, segRaw, segEntryInLogfmt,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
					)
				}
			}
			var markerStr string
			if m.start <= m.end && m.end <= len(retainedRaw) {
				markerStr = retainedRaw[m.start:m.end]
				pos = m.end
			}
			if needSegSlice {
				segOuts[i] = segOut
				segRaws[i] = segRaw
				segMetas[i] = segMeta
				markerStrs[i] = markerStr
			} else {
				out.WriteString(segOut)
				out.WriteString(markerStr)
			}
			segEntryInLogfmt = m.exitLogfmt || m.exitQuote == diagOpenQuoteEscapedLogfmt
			segID++
		}
		var tailSegOut string
		var tailSegRaw []diagRawLineEntry
		var tailSegMeta []diagRetainedLineMeta
		if pos < len(retainedRaw) || (hasPendingLine && segID == curSegID && len(multilineSecrets) > 0) {
			tailSegRaw = takeSegRawLines(segID)
			usePending := hasPendingLine && segID == curSegID
			var tailSegAuthArray pendingAuthArrayState
			if usePending {
				tailSegAuthArray = pendingExplicitAuthArray
			}
			segOut, rebuiltPending, handledPending, crossed, _, segMeta, _, _ := sanitizeSegmentWithMultilineRecoveryDetailedWithExplicitBearer(
				retainedRaw, pos, len(retainedRaw), tailSegRaw, segEntryInLogfmt,
				usePending, pendingRaw, pendingClean, inPEMBlock, pendingBearer, pendingBearerFold, pendingBearerFoldMin,
				pendingExplicitBearer && usePending, pendingExplicitAuthHeaderOnly && usePending, tailSegAuthArray,
				pendingQuotedSecret, pendingLogfmtQuoted, pendingSuppress,
				quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
			)
			if pendingResolvedShortFold && len(pendingShortFold) > 0 && segOut != "" {
				segOut, segMeta = applyResolvedShortFoldToTailSegOut(segOut, pos, segMeta, pendingShortFold)
			}
			tailSegOut = segOut
			tailSegMeta = segMeta
			if handledPending {
				pendingClean = rebuiltPending
				pendingCrossed = crossed
				if pendingClean != "" {
					hasTrailingCR := strings.HasSuffix(pendingClean, "\r")
					pendingCleanTrim := strings.TrimSuffix(pendingClean, "\r")
					pendingExplicitQuote := pendingQuotedSecret
					pendingAuthArr := pendingExplicitAuthArray
					if crossed {
						pendingExplicitQuote = diagOpenQuoteNone
						pendingAuthArr = pendingAuthArrayState{}
					}
					if remSpans := collectPendingExplicitBearerSpansWithAuthArray(
						pendingCleanTrim,
						false,
						pendingBearer && !crossed,
						pendingExplicitBearer && !crossed,
						pendingExplicitAuthHeaderOnly && !crossed,
						pendingAuthArr,
						pendingExplicitQuote,
					); len(remSpans) > 0 {
						pendingClean = applyDiagRedactionSpans(pendingCleanTrim, remSpans)
						if hasTrailingCR {
							pendingClean += "\r"
						}
					}
				}
			}
		}
		if needSegSlice {
			if segID < len(segOuts) {
				segOuts[segID] = tailSegOut
				segRaws[segID] = tailSegRaw
				segMetas[segID] = tailSegMeta
			}
			segOuts, pendingClean = applyOverlongCrossOmittedRedactions(
				segOuts, segRaws, segMetas, omittedMarkers,
				hasPendingLine, pendingRaw, pendingClean, curSegID,
				overlongMLSpecs, preparedSecrets, redactedExporterForms,
			)
			for i := 0; i < len(markerStrs); i++ {
				out.WriteString(segOuts[i])
				out.WriteString(markerStrs[i])
			}
			if len(segOuts) > len(markerStrs) {
				out.WriteString(segOuts[len(markerStrs)])
			}
		} else {
			out.WriteString(tailSegOut)
		}
	}
	if out.Len() > collectorMaxDiagBytes {
		cur := out.String()[:collectorMaxDiagBytes]
		if lastNL := strings.LastIndexByte(cur, '\n'); lastNL >= 0 {
			cur = cur[:lastNL+1]
		}
		out.Reset()
		out.WriteString(cur)
		truncated = true
	}
	switch {
	case truncated:
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
		out.WriteString("[diagnostics truncated]")
	case dropping:
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
		if droppingSawPEM {
			out.WriteString("[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]")
		} else {
			out.WriteString("[overlong diagnostic line omitted]")
		}
	case hasPendingLine:
		if !pendingSuppress {
			switch {
			case pendingCrossed && strings.HasSuffix(out.String(), "[REDACTED]\n") && strings.HasPrefix(pendingClean, "[REDACTED]"):
				cur := out.String()
				trimmedPrev := cur[:len(cur)-1]
				tailPending := pendingClean[len("[REDACTED]"):]
				if len(trimmedPrev)+len(tailPending) <= collectorMaxDiagBytes {
					out.Reset()
					out.WriteString(trimmedPrev)
					out.WriteString(tailPending)
				} else {
					out.WriteString("[diagnostics truncated]")
				}
			case out.Len()+len(pendingClean) <= collectorMaxDiagBytes:
				out.WriteString(pendingClean)
			default:
				if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
					out.WriteByte('\n')
				}
				out.WriteString("[diagnostics truncated]")
			}
		}
	}
	res := out.String()
	if multilineHasOmitted && len(omittedMarkers) > 0 {
		var omittedSecrets []string
		for _, s := range multilineSecrets {
			if strings.Contains(s, "[overlong diagnostic line omitted]") {
				omittedSecrets = append(omittedSecrets, s)
			}
		}
		if len(omittedSecrets) > 0 {
			res = applyDiagRedactionSpans(res, collectLiteralSecretSpans(res, omittedSecrets))
		}
	}
	return strings.TrimSpace(res)
}

func isBearerTokenByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == '~' || b == '+' || b == '/' || b == '=' || b == '-'
}

func skipFoldedBearerIndent(s string) int {
	ws := 0
	for ws < len(s) {
		switch {
		case isHorizontalOrVerticalSpace(s[ws]):
			ws++
		case s[ws] == '\\':
			if escLen := matchBearerEscapedSepLen(s[ws:], false); escLen > 0 {
				ws += escLen
				continue
			}
			return ws
		default:
			return ws
		}
	}
	return ws
}

func matchBearerFoldedGap(s string) int {
	pos := matchBearerFoldedNewlinePrefix(s)
	if pos == 0 {
		return 0
	}
	ws := skipFoldedBearerIndent(s[pos:])
	if ws == 0 {
		return 0
	}
	return pos + ws
}

func isFoldContinuationBoundary(s string, pos int) bool {
	if pos >= len(s) {
		return true
	}
	switch s[pos] {
	case '\r', '\n', '\f', '\v', '"':
		return true
	}
	if s[pos] == '\\' {
		bs := 1
		for pos+bs < len(s) && s[pos+bs] == '\\' {
			bs++
		}
		if pos+bs < len(s) {
			switch s[pos+bs] {
			case '"', 'n', 'r', 'f', 'v':
				return true
			}
			if strings.HasPrefix(s[pos+bs:], "u000") && pos+bs+4 < len(s) {
				switch s[pos+bs+4] {
				case 'a', 'A', 'b', 'B', 'c', 'C', 'd', 'D':
					return true
				}
			}
		}
	}
	return matchBearerFoldedGap(s[pos:]) > 0
}

func applyResolvedShortFoldToTailSegOut(tailSegOut string, segStart int, segMeta []diagRetainedLineMeta, pending []diagPendingShortFoldLine) (string, []diagRetainedLineMeta) {
	type tailPatch struct {
		start    int
		end      int
		absStart int
		absEnd   int
		delta    int
		metaIdx  int
	}
	var patches []tailPatch
	for _, ps := range pending {
		if ps.token == "" {
			continue
		}
		mIdx, found := slices.BinarySearchFunc(segMeta, ps.metaID, func(m diagRetainedLineMeta, id int32) int {
			if m.maxID < id {
				return -1
			}
			if m.minID > id {
				return 1
			}
			return 0
		})
		if !found {
			continue
		}
		m := segMeta[mIdx]
		relStart := int(m.cleanStart) - segStart
		relEnd := int(m.cleanEnd) - segStart
		if relEnd > relStart && relEnd <= len(tailSegOut) && tailSegOut[relEnd-1] == '\n' {
			relEnd--
		}
		if relEnd > relStart && relEnd <= len(tailSegOut) && tailSegOut[relEnd-1] == '\r' {
			relEnd--
		}
		posStart := relEnd - len(ps.token)
		if posStart < relStart+int(m.collapsedPrefixLen) || relEnd > len(tailSegOut) {
			continue
		}
		if tailSegOut[posStart:relEnd] != ps.token {
			continue
		}
		if len(patches) > 0 && posStart < patches[len(patches)-1].end {
			continue
		}
		patches = append(patches, tailPatch{
			start:    posStart,
			end:      relEnd,
			absStart: segStart + posStart,
			absEnd:   segStart + relEnd,
			delta:    len("[REDACTED]") - (relEnd - posStart),
			metaIdx:  mIdx,
		})
	}
	if len(patches) == 0 {
		return tailSegOut, segMeta
	}
	var sb strings.Builder
	delta := 0
	minMetaIdx := patches[0].metaIdx
	for _, pt := range patches {
		delta += pt.delta
		if pt.metaIdx < minMetaIdx {
			minMetaIdx = pt.metaIdx
		}
	}
	if growCap := len(tailSegOut) + delta; growCap > 0 {
		sb.Grow(growCap)
	}
	cur := 0
	for _, pt := range patches {
		if pt.start > cur {
			sb.WriteString(tailSegOut[cur:pt.start])
		}
		sb.WriteString("[REDACTED]")
		cur = pt.end
	}
	if cur < len(tailSegOut) {
		sb.WriteString(tailSegOut[cur:])
	}
	outStr := sb.String()
	outMaxEnd := segStart + len(outStr)
	outMeta := slices.Clone(segMeta)
	shiftStartPos := func(oldPos int) int {
		s := 0
		for _, pt := range patches {
			if oldPos > pt.absStart {
				s += pt.delta
			}
		}
		return min(outMaxEnd, max(segStart, oldPos+s))
	}
	shiftEndPos := func(oldPos int) int {
		s := 0
		for _, pt := range patches {
			if oldPos >= pt.absEnd {
				s += pt.delta
			}
		}
		return min(outMaxEnd, max(segStart, oldPos+s))
	}
	for i := minMetaIdx; i < len(outMeta); i++ {
		shiftedStart := shiftStartPos(int(outMeta[i].cleanStart))
		shiftedEnd := max(shiftedStart, shiftEndPos(int(outMeta[i].cleanEnd)))
		outMeta[i].cleanStart = int32(shiftedStart)
		outMeta[i].cleanEnd = int32(shiftedEnd)
	}
	return outStr, outMeta
}

func scanBearerTokenSpanFrom(raw string, tokStart int) (diagSpan, int, bool) {
	return scanBearerTokenSpanMinBytes(raw, tokStart, 8)
}

func scanBearerTokenSpanMinBytes(raw string, tokStart, minTokenBytes int) (diagSpan, int, bool) {
	sp, end, _, ok := scanBearerTokenSpanMinBytesWithLen(raw, tokStart, minTokenBytes)
	return sp, end, ok
}

func scanBearerTokenSpanMinBytesWithLen(raw string, tokStart, minTokenBytes int) (diagSpan, int, int, bool) {
	if tokStart >= len(raw) {
		return diagSpan{}, tokStart, 0, false
	}
	tok1End := tokStart
	for tok1End < len(raw) && isBearerTokenByte(raw[tok1End]) {
		tok1End++
	}
	if tok1End == tokStart {
		return diagSpan{}, tokStart, 0, false
	}
	curEnd := tok1End
	tokenBytes := tok1End - tokStart
	for curEnd < len(raw) && isFoldContinuationBoundary(raw, curEnd) {
		gap := matchBearerFoldedGap(raw[curEnd:])
		if gap == 0 {
			break
		}
		segStart := curEnd + gap
		segEnd := segStart
		for segEnd < len(raw) && isBearerTokenByte(raw[segEnd]) {
			segEnd++
		}
		if segEnd == segStart || !isFoldContinuationBoundary(raw, segEnd) {
			break
		}
		tokenBytes += segEnd - segStart
		curEnd = segEnd
	}
	if tokenBytes >= minTokenBytes {
		return diagSpan{
			start: tokStart,
			end:   curEnd,
			kind:  diagSpanCred,
			repl:  "[REDACTED]",
		}, curEnd, tokenBytes, true
	}
	return diagSpan{}, tokStart, 0, false
}

func hasBearerWordFoldASCII(s string, pos int) bool {
	return pos+6 <= len(s) &&
		(s[pos]|0x20) == 'b' &&
		(s[pos+1]|0x20) == 'e' &&
		(s[pos+2]|0x20) == 'a' &&
		(s[pos+3]|0x20) == 'r' &&
		(s[pos+4]|0x20) == 'e' &&
		(s[pos+5]|0x20) == 'r'
}

func hasBearerIntroLeftBoundary(s string, bStart int) bool {
	if bStart == 0 {
		return true
	}
	prev := s[bStart-1]
	if !isASCIIWordByte(prev) {
		return true
	}
	lowPrev := prev
	if lowPrev >= 'A' && lowPrev <= 'Z' {
		lowPrev += 'a' - 'A'
	}
	switch lowPrev {
	case 'n', 'r', 't', 'f', 'v':
		return bStart >= 2 && s[bStart-2] == '\\'
	case '9', 'a', 'b', 'c', 'd':
		return bStart >= 6 && s[bStart-6] == '\\' && hasSuffixEqualFoldASCII(s, bStart-1, "u000")
	default:
		return false
	}
}

func consumeBearerIntroSepEnd(s string, p int) int {
	for p < len(s) {
		ch := s[p]
		if isHorizontalOrVerticalSpace(ch) || ch == '\r' || ch == '\n' {
			p++
			continue
		}
		if ch == '\\' {
			if escLen := matchBearerEscapedSepLen(s[p:], true); escLen > 0 {
				p += escLen
				continue
			}
		}
		break
	}
	return p
}

func matchBearerIntroAt(s string, pos int) (tokStart int, ok bool) {
	if !hasBearerWordFoldASCII(s, pos) {
		return 0, false
	}
	tokStart = consumeBearerIntroSepEnd(s, pos+6)
	if tokStart <= pos+6 {
		return 0, false
	}
	return tokStart, true
}

type bearerIntroScanner struct {
	s        string
	pos      int
	nextLow  int
	nextHigh int
}

func newBearerIntroScanner(s string) bearerIntroScanner {
	return bearerIntroScanner{s: s, nextLow: -2, nextHigh: -2}
}

func (sc *bearerIntroScanner) next() (bStart, tokStart int, ok bool) {
	for sc.pos+6 < len(sc.s) {
		if sc.nextLow != -1 && sc.nextLow < sc.pos {
			if rel := strings.IndexByte(sc.s[sc.pos:], 'b'); rel >= 0 {
				sc.nextLow = sc.pos + rel
			} else {
				sc.nextLow = -1
			}
		}
		if sc.nextHigh != -1 && sc.nextHigh < sc.pos {
			if rel := strings.IndexByte(sc.s[sc.pos:], 'B'); rel >= 0 {
				sc.nextHigh = sc.pos + rel
			} else {
				sc.nextHigh = -1
			}
		}
		var cand int
		switch {
		case sc.nextLow >= 0 && sc.nextHigh >= 0:
			cand = min(sc.nextLow, sc.nextHigh)
		case sc.nextLow >= 0:
			cand = sc.nextLow
		case sc.nextHigh >= 0:
			cand = sc.nextHigh
		default:
			sc.pos = len(sc.s)
			return 0, 0, false
		}
		if cand+6 >= len(sc.s) {
			sc.pos = len(sc.s)
			return 0, 0, false
		}
		if hasBearerWordFoldASCII(sc.s, cand) && hasBearerIntroLeftBoundary(sc.s, cand) {
			if tokEnd := consumeBearerIntroSepEnd(sc.s, cand+6); tokEnd > cand+6 {
				sc.pos = tokEnd
				return cand, tokEnd, true
			}
		}
		sc.pos = cand + 1
	}
	return 0, 0, false
}

func collectPendingExplicitBearerSpans(
	pendingTrim string,
	inPEMBlock, pendingBearer, pendingExplicitBearer, pendingExplicitAuthHeaderOnly bool,
	pendingQuotedSecret diagOpenQuoteKind,
) []diagSpan {
	return collectPendingExplicitBearerSpansWithAuthArray(
		pendingTrim,
		inPEMBlock, pendingBearer, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingAuthArrayState{},
		pendingQuotedSecret,
	)
}

func collectPendingExplicitBearerSpansWithAuthArray(
	pendingTrim string,
	inPEMBlock, pendingBearer, pendingExplicitBearer, pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
) []diagSpan {
	if pendingTrim == "" {
		return nil
	}
	slice := pendingTrim
	baseOff := 0
	if inPEMBlock {
		endLoc := reDiagPEMEnd.FindStringIndex(pendingTrim)
		if endLoc == nil || endLoc[1] >= len(pendingTrim) {
			return nil
		}
		baseOff = endLoc[1]
		slice = pendingTrim[baseOff:]
	}
	var out []diagSpan
	if !inPEMBlock && pendingBearer && pendingExplicitBearer && pendingQuotedSecret == diagOpenQuoteNone {
		const bearerPrefix = "Bearer\n"
		combined := bearerPrefix + slice
		if tokStart, ok := matchBearerIntroAt(combined, 0); ok {
			if tokEnd := scanSingleBearerTokenEnd(combined, tokStart); tokEnd > tokStart &&
				tokEnd > len(bearerPrefix) &&
				isShortExplicitBearerEndTrailer(combined, tokEnd) {
				out = append(out, diagSpan{
					start: baseOff + max(0, tokStart-len(bearerPrefix)),
					end:   baseOff + tokEnd - len(bearerPrefix),
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
		}
	}
	if !inPEMBlock && !pendingBearer && (pendingExplicitAuthHeaderOnly || pendingExplicitAuthArray.active || pendingExplicitAuthArray.headerMode != pendingAuthHeaderNone) && pendingQuotedSecret == diagOpenQuoteNone {
		out = append(out, collectFoldedAuthHeaderBearerSpansWithMode(slice, baseOff, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray)...)
	}
	if strings.IndexByte(slice, 'b') < 0 && strings.IndexByte(slice, 'B') < 0 {
		return out
	}
	for sc := newBearerIntroScanner(slice); ; {
		bStart, tokStart, ok := sc.next()
		if !ok {
			break
		}
		if bStart > 0 && isHTTPAuthHeaderPrefixBeforeBearer(slice[:bStart]) && tokStart < len(slice) {
			if tokEnd := scanSingleBearerTokenEnd(slice, tokStart); tokEnd > tokStart &&
				isShortExplicitBearerEndTrailer(slice, tokEnd) {
				out = append(out, diagSpan{
					start: baseOff + tokStart,
					end:   baseOff + tokEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				sc.pos = tokEnd
			}
		}
	}
	return out
}

func isPendingExplicitBearerHeaderLine(tail, clean string) bool {
	for _, candidate := range []string{clean, tail} {
		if candidate == "" || (strings.IndexByte(candidate, 'b') < 0 && strings.IndexByte(candidate, 'B') < 0) {
			continue
		}
		if m := reDiagPendingBearerLine.FindStringSubmatchIndex(candidate); len(m) >= 4 {
			bStart := m[2]
			if bStart > 0 && isHTTPAuthHeaderPrefixBeforeBearer(candidate[:bStart]) {
				return true
			}
		}
	}
	return false
}

func isJSONEscapedQuoteBS(bs int) bool {
	return bs > 0 && (bs&(bs+1)) == 0
}

func authArrayQuoteMatches(expectedQuoteBS, actualQuoteBS int) bool {
	switch expectedQuoteBS {
	case -1:
		return true
	case -2:
		return isJSONEscapedQuoteBS(actualQuoteBS)
	default:
		return actualQuoteBS == expectedQuoteBS
	}
}

func findPendingExplicitAuthArrayCommaBracket(trimmed string) (bracketIdx, valQuoteBS int, ok bool) {
	if !strings.ContainsRune(trimmed, '[') || len(trimmed) < 2 || trimmed[len(trimmed)-1] != ',' {
		return -1, -1, false
	}
	elemEnd := trimRightJSONWhitespaceEndFrom(trimmed, len(trimmed)-1, 0, true)
	if elemEnd <= 0 || trimmed[elemEnd-1] != '"' {
		return -1, -1, false
	}
	bsClose := countBackslashesBefore(trimmed, elemEnd-1)
	if len(trimmed)-(elemEnd-1) >= maxJSONAuthArrayLookbackBytes || bsClose >= maxJSONAuthArrayLookbackBytes {
		return -1, -1, false
	}
	var candBS [13]int
	candCount := 0
	if bsClose%2 == 0 {
		candBS[candCount] = 0
		candCount++
	} else {
		for d := 1; d <= bsClose && candCount < len(candBS); d = 2*d + 1 {
			if d == bsClose || classifyJSONEscapedQuoteBS(bsClose, d) == jsonEscapedQuoteClose {
				candBS[candCount] = d
				candCount++
			}
		}
	}
	for _, bs := range candBS[:candCount] {
		probeSuffix := `"`
		if bs > 0 {
			probeSuffix = strings.Repeat(`\`, bs) + `"`
		}
		matched, bIdx := isHTTPAuthHeaderPrefixBeforeBearerWithBracket(trimmed + probeSuffix)
		if matched && bIdx >= 0 && len(trimmed)-(bIdx+1) < maxJSONAuthArrayLookbackBytes {
			return bIdx, bs, true
		}
	}
	return -1, -1, false
}

func classifyAuthArrayOpenBracketPrefix(beforeBracket string, escapedWS bool) (quoteBS int, ok bool) {
	if len(beforeBracket) < 2 || (beforeBracket[len(beforeBracket)-1] != ':' && beforeBracket[len(beforeBracket)-1] != '=') {
		return -1, false
	}
	if isHTTPAuthHeaderPrefixBeforeBearer(beforeBracket) {
		if escapedWS {
			return -2, true
		}
		return -1, true
	}
	if beforeBracket[len(beforeBracket)-1] == '=' {
		hasPlain := !escapedWS && isHTTPAuthHeaderPrefixBeforeBearer(beforeBracket+`"`)
		hasEscaped := isHTTPAuthHeaderPrefixBeforeBearer(beforeBracket + `\"`)
		switch {
		case hasPlain && hasEscaped:
			return -1, true
		case hasPlain:
			return 0, true
		case hasEscaped:
			return -2, true
		}
	}
	return -1, false
}

func classifyExplicitAuthHeaderOrArrayOpener(candidate string) (headerOnly bool, headerMode uint8, bracketIdx, trimmedLen, quoteBS int, isArray bool) {
	trimmed := strings.TrimRight(candidate, " \t\v\f\r")
	if len(trimmed) < 2 {
		return false, pendingAuthHeaderNone, -1, 0, -1, false
	}
	switch trimmed[len(trimmed)-1] {
	case ':':
		if isHTTPAuthHeaderPrefixBeforeBearer(trimmed) {
			return true, pendingAuthHeaderNone, -1, len(trimmed), -1, false
		}
	case '=':
		if isHTTPAuthHeaderPrefixBeforeBearer(trimmed) {
			return false, pendingAuthHeaderQuotedOnly, -1, len(trimmed), -1, false
		}
		hasPlain := isHTTPAuthHeaderPrefixBeforeBearer(trimmed + `"`)
		hasEscaped := isHTTPAuthHeaderPrefixBeforeBearer(trimmed + `\"`)
		switch {
		case hasPlain && hasEscaped:
			return false, pendingAuthHeaderQuotedOnly, -1, len(trimmed), -1, false
		case hasPlain:
			return false, pendingAuthHeaderPlainQuotedOnly, -1, len(trimmed), -1, false
		case hasEscaped:
			return false, pendingAuthHeaderEscapedOnly, -1, len(trimmed), -1, false
		}
	case '[':
		beforeBracketRaw := strings.TrimRight(trimmed[:len(trimmed)-1], " \t\v\f\r")
		if qBS, ok := classifyAuthArrayOpenBracketPrefix(beforeBracketRaw, false); ok {
			return false, pendingAuthHeaderNone, len(trimmed) - 1, len(trimmed), qBS, true
		}
		beforeBracketEsc := trimRightJSONWhitespaceEndFrom(trimmed, len(trimmed)-1, 0, true)
		if beforeBracketEsc < len(beforeBracketRaw) {
			if qBS, ok := classifyAuthArrayOpenBracketPrefix(trimmed[:beforeBracketEsc], true); ok {
				return false, pendingAuthHeaderNone, len(trimmed) - 1, len(trimmed), qBS, true
			}
		}
	case ',':
		if bIdx, qBS, ok := findPendingExplicitAuthArrayCommaBracket(trimmed); ok {
			return false, pendingAuthHeaderNone, bIdx, len(trimmed), qBS, true
		}
	default:
		escEnd := trimRightJSONWhitespaceEndFrom(trimmed, len(trimmed), 0, true)
		if escEnd < len(trimmed) && escEnd >= 2 {
			switch trimmed[escEnd-1] {
			case ':', '=':
				hdr := trimmed[:escEnd]
				if isHTTPAuthHeaderPrefixBeforeBearer(hdr) || (trimmed[escEnd-1] == '=' && isHTTPAuthHeaderPrefixBeforeBearer(hdr+`\"`)) {
					return false, pendingAuthHeaderEscapedOnly, -1, escEnd, -1, false
				}
			case '[':
				beforeBracketEsc := trimRightJSONWhitespaceEndFrom(trimmed, escEnd-1, 0, true)
				if qBS, ok := classifyAuthArrayOpenBracketPrefix(trimmed[:beforeBracketEsc], true); ok {
					return false, pendingAuthHeaderNone, escEnd - 1, escEnd, qBS, true
				}
			case ',':
				if bIdx, qBS, ok := findPendingExplicitAuthArrayCommaBracket(trimmed[:escEnd]); ok && qBS > 0 {
					return false, pendingAuthHeaderNone, bIdx, escEnd, qBS, true
				}
			}
		}
	}
	return false, pendingAuthHeaderNone, -1, 0, -1, false
}

func detectPendingExplicitAuthHeaderAndArrayState(tail, clean string, eolBytes int) (headerOnly bool, arr pendingAuthArrayState) {
	for _, candidate := range []string{clean, tail} {
		if candidate == "" {
			continue
		}
		isHdr, hMode, bIdx, tLen, qBS, isArr := classifyExplicitAuthHeaderOrArrayOpener(candidate)
		if isHdr {
			return true, pendingAuthArrayState{}
		}
		if hMode != pendingAuthHeaderNone {
			return false, pendingAuthArrayState{headerMode: hMode}
		}
		if !isArr {
			continue
		}
		// Measure byte distances from raw tail when it also classifies as the array opener,
		// matching direct span offsets across lines containing earlier redacted values.
		offCand := candidate
		if tail != "" && tail != candidate {
			if _, _, tailBIdx, tailTLen, tailQBS, tailArr := classifyExplicitAuthHeaderOrArrayOpener(tail); tailArr {
				offCand = tail
				bIdx = tailBIdx
				tLen = tailTLen
				qBS = tailQBS
			}
		}
		distToDelim := tLen - (bIdx + 1)
		if distToDelim >= maxJSONAuthArrayLookbackBytes {
			return false, pendingAuthArrayState{}
		}
		return false, pendingAuthArrayState{
			active:          true,
			distToLastDelim: uint16(distToDelim),
			distToEOL:       uint16(min((len(offCand)-(bIdx+1))+eolBytes, maxJSONAuthArrayLookbackBytes)),
			quoteBS:         int32(qBS),
		}
	}
	return false, pendingAuthArrayState{}
}

func findLeadingAuthArrayBracketFromPendingHeader(line string, leadWS int, allowPlainHeaderOnly bool, headerMode uint8) (bracketPos, openQuoteBS int, ok bool) {
	if !allowPlainHeaderOnly && headerMode == pendingAuthHeaderNone {
		return -1, -1, false
	}
	if leadWS >= len(line) {
		return -1, -1, false
	}
	pos := leadWS
	usedEscBeforeBracket := false
	if line[pos] != '[' {
		if headerMode == pendingAuthHeaderPlainQuotedOnly {
			return -1, -1, false
		}
		pEsc := skipJSONArrayWhitespaceForward(line, pos, true)
		if pEsc <= pos || pEsc >= len(line) || line[pEsc] != '[' {
			return -1, -1, false
		}
		pos = pEsc
		usedEscBeforeBracket = true
	}
	switch {
	case headerMode == pendingAuthHeaderEscapedOnly || usedEscBeforeBracket:
		openQuoteBS = -2
	case headerMode == pendingAuthHeaderPlainQuotedOnly:
		openQuoteBS = 0
	default:
		openQuoteBS = -1
	}
	return pos, openQuoteBS, true
}

func detectContinuationAuthArrayFromPendingHeader(tail, clean string, eolBytes int, allowPlainHeaderOnly bool, headerMode uint8) (pendingAuthArrayState, bool) {
	if !allowPlainHeaderOnly && headerMode == pendingAuthHeaderNone {
		return pendingAuthArrayState{}, false
	}
	matchCand := func(cand string) (distToDelim, distToEOL int, qBS int, matched bool) {
		if cand == "" {
			return 0, 0, -1, false
		}
		leadWS := skipJSONArrayWhitespaceForward(cand, 0, false)
		bPos, openQuoteBS, ok := findLeadingAuthArrayBracketFromPendingHeader(cand, leadWS, allowPlainHeaderOnly, headerMode)
		if !ok {
			return 0, 0, -1, false
		}
		afterBracket := cand[bPos+1:]
		if strings.TrimRight(afterBracket, " \t\v\f\r") == "" {
			return 0, len(afterBracket) + eolBytes, openQuoteBS, true
		}
		if trimRightJSONWhitespaceEndFrom(afterBracket, len(afterBracket), 0, true) == 0 {
			if openQuoteBS == 0 {
				return 0, 0, -1, false
			}
			if openQuoteBS == -1 {
				openQuoteBS = -2
			}
			return 0, len(afterBracket) + eolBytes, openQuoteBS, true
		}
		commaEnd, outBS, ok := matchJSONArrayElementsOnlyLine(afterBracket, openQuoteBS)
		if !ok || commaEnd >= maxJSONAuthArrayLookbackBytes {
			return 0, 0, -1, false
		}
		return commaEnd, len(afterBracket) + eolBytes, outBS, true
	}
	for _, cand := range []string{clean, tail} {
		if dDelim, dEOL, qBS, ok := matchCand(cand); ok {
			if tail != "" && tail != cand {
				if tDelim, tEOL, tQBS, tailOK := matchCand(tail); tailOK {
					dDelim, dEOL, qBS = tDelim, tEOL, tQBS
				}
			}
			return pendingAuthArrayState{
				active:          true,
				distToLastDelim: uint16(dDelim),
				distToEOL:       uint16(min(dEOL, maxJSONAuthArrayLookbackBytes)),
				quoteBS:         int32(qBS),
			}, true
		}
	}
	return pendingAuthArrayState{}, false
}

func isPendingExplicitAuthHeaderOnlyLine(tail, clean string) bool {
	for _, candidate := range []string{clean, tail} {
		if candidate == "" {
			continue
		}
		isHdr, hMode, _, _, _, _ := classifyExplicitAuthHeaderOrArrayOpener(candidate)
		if isHdr || hMode != pendingAuthHeaderNone {
			return true
		}
	}
	return false
}

func findClosingJSONQuoteForBS(s string, valQuoteBS int) int {
	if valQuoteBS == 0 {
		rel := scanUnescapedQuoteOrEOL(s)
		if rel >= len(s) {
			return -1
		}
		return rel + 1
	}
	bsRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			bsRun++
			continue
		}
		if s[i] == '\n' {
			return -1
		}
		if s[i] == '"' {
			switch classifyJSONEscapedQuoteBS(bsRun, valQuoteBS) {
			case jsonEscapedQuoteClose:
				return i + 1
			case jsonEscapedQuoteInner:
			default:
				return -1
			}
		}
		bsRun = 0
	}
	return -1
}

func skipJSONArrayWhitespaceForward(s string, pos int, allowEscapedWS bool) int {
	for pos < len(s) {
		if isHorizontalOrVerticalSpace(s[pos]) || s[pos] == '\r' {
			pos++
			continue
		}
		if allowEscapedWS && pos+1 < len(s) && s[pos] == '\\' && (s[pos+1] == 'n' || s[pos+1] == 'r' || s[pos+1] == 't') {
			pos += 2
			continue
		}
		break
	}
	return pos
}

func matchJSONArrayElementsOnlyLine(candidate string, expectedQuoteBS int) (commaEnd, outQuoteBS int, ok bool) {
	rightTrimmed := strings.TrimRight(candidate, " \t\v\f\r")
	workEnd := len(rightTrimmed)
	trimmedEscTrail := false
	if workEnd < 3 || rightTrimmed[workEnd-1] != ',' {
		if expectedQuoteBS == 0 {
			return 0, -1, false
		}
		escEnd := trimRightJSONWhitespaceEndFrom(rightTrimmed, workEnd, 0, true)
		if escEnd == workEnd || escEnd < 3 || rightTrimmed[escEnd-1] != ',' {
			return 0, -1, false
		}
		workEnd = escEnd
		trimmedEscTrail = true
	}
	work := rightTrimmed[:workEnd]
	pos := skipJSONArrayWhitespaceForward(work, 0, expectedQuoteBS > 0 || expectedQuoteBS == -2)
	if expectedQuoteBS == -1 {
		if pEsc := skipJSONArrayWhitespaceForward(work, pos, true); pEsc > pos {
			bs := 0
			for pEsc+bs < len(work) && work[pEsc+bs] == '\\' {
				bs++
			}
			if isJSONEscapedQuoteBS(bs) && pEsc+bs < len(work) && work[pEsc+bs] == '"' {
				pos = pEsc
			}
		}
	}
	elemCount := 0
	outBS := expectedQuoteBS
	for pos < len(work) {
		if elemCount > 0 {
			pos = skipJSONArrayWhitespaceForward(work, pos, outBS > 0)
		}
		if pos >= len(work) {
			return 0, -1, false
		}
		bs := 0
		for pos+bs < len(work) && work[pos+bs] == '\\' {
			bs++
		}
		if (bs > 0 && !isJSONEscapedQuoteBS(bs)) || pos+bs >= len(work) || work[pos+bs] != '"' {
			return 0, -1, false
		}
		if !authArrayQuoteMatches(outBS, bs) {
			return 0, -1, false
		}
		if outBS < 0 {
			outBS = bs
		}
		pos += bs + 1
		step := findClosingJSONQuoteForBS(work[pos:], bs)
		if step < 0 {
			return 0, -1, false
		}
		pos += step
		elemCount++
		pos = skipJSONArrayWhitespaceForward(work, pos, outBS > 0)
		if pos >= len(work) || work[pos] != ',' {
			return 0, -1, false
		}
		pos++
		if pos == len(work) {
			break
		}
	}
	if elemCount > 0 && (!trimmedEscTrail || outBS > 0) {
		return len(work), outBS, true
	}
	return 0, -1, false
}

func matchPendingExplicitAuthArrayElementLine(tail, clean string, expectedQuoteBS int) (commaEnd int, matched string, outQuoteBS int, ok bool) {
	for _, candidate := range []string{clean, tail} {
		if candidate == "" {
			continue
		}
		cEnd, cBS, matchedOK := matchJSONArrayElementsOnlyLine(candidate, expectedQuoteBS)
		if !matchedOK {
			continue
		}
		if tail != "" && tail != candidate {
			if tailCEnd, tailBS, tailOK := matchJSONArrayElementsOnlyLine(tail, expectedQuoteBS); tailOK {
				return tailCEnd, tail, tailBS, true
			}
		}
		return cEnd, candidate, cBS, true
	}
	return 0, "", -1, false
}

func hasFoldedAuthHeaderBearerIntroAt(s string, bStart int, allowPlainHeaderOnly bool, authArray pendingAuthArrayState) bool {
	hasPendingHeader := allowPlainHeaderOnly || authArray.headerMode != pendingAuthHeaderNone
	if !hasPendingHeader && !authArray.active {
		return false
	}
	leadWS := skipJSONArrayWhitespaceForward(s, 0, false)
	if bStart < leadWS || leadWS >= len(s) {
		return false
	}
	elemZeroOK := false
	if wordStart, leadQuoteBS, quotedStart, ok := matchFoldedBearerQuotePrefixAt(s, leadWS); ok && wordStart == bStart {
		elemZeroOK = canMatchFoldedBearerElementZero(allowPlainHeaderOnly, authArray, quotedStart, false, leadQuoteBS)
	} else if leadEsc := skipJSONArrayWhitespaceForward(s, leadWS, true); leadEsc > leadWS {
		if wordStart, leadQuoteBS, quotedStart, escOK := matchFoldedBearerQuotePrefixAt(s, leadEsc); escOK && quotedStart && isJSONEscapedQuoteBS(leadQuoteBS) && wordStart == bStart {
			elemZeroOK = canMatchFoldedBearerElementZero(allowPlainHeaderOnly, authArray, true, true, leadQuoteBS)
		}
	}
	if elemZeroOK {
		return true
	}
	if !authArray.active && hasPendingHeader {
		if bPos, openQuoteBS, bOK := findLeadingAuthArrayBracketFromPendingHeader(s, leadWS, allowPlainHeaderOnly, authArray.headerMode); bOK && bPos+1 < bStart {
			subState := pendingAuthArrayState{active: true, quoteBS: int32(openQuoteBS)}
			if isJSONArrayElementsOnlyPrefixWithAuthState(s[bPos+1:], 0, bStart-(bPos+1), subState) {
				return true
			}
		}
	}
	if authArray.active && bStart > leadWS {
		return isJSONArrayElementsOnlyPrefixWithAuthState(s, leadWS, bStart, authArray)
	}
	return false
}

func isFoldedBearerContinuationIntroLine(line, tail, clean string, allowPlainHeaderOnly bool, authArray pendingAuthArrayState) bool {
	if !allowPlainHeaderOnly && !authArray.active && authArray.headerMode == pendingAuthHeaderNone {
		return false
	}
	cand := tail
	if tail != line {
		cand = clean
	}
	if cand == "" || (strings.IndexByte(cand, 'b') < 0 && strings.IndexByte(cand, 'B') < 0) {
		return false
	}
	m := reDiagPendingBearerLine.FindStringSubmatchIndex(cand)
	if len(m) < 4 {
		return false
	}
	return hasFoldedAuthHeaderBearerIntroAt(cand, m[2], allowPlainHeaderOnly, authArray)
}

func scanSingleBearerTokenEnd(raw string, tokStart int) int {
	tokEnd := tokStart
	for tokEnd < len(raw) && isBearerTokenByte(raw[tokEnd]) {
		tokEnd++
	}
	return tokEnd
}

func isExplicitBearerTrailerDelimiter(b byte) bool {
	switch b {
	case '"', ',', ';', ')', ']', '}':
		return true
	default:
		return false
	}
}

func looksLikeHTTPHeaderPrefixAfterNewline(rem string) bool {
	if rem == "" {
		return false
	}
	first := rem[0]
	if (first < 'a' || first > 'z') && (first < 'A' || first > 'Z') {
		return false
	}
	i := 1
	for i < len(rem) && i < 64 {
		b := rem[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' {
			i++
			continue
		}
		break
	}
	if i >= len(rem) || rem[i] != ':' {
		return false
	}
	if i+1 < len(rem) && (rem[i+1] == '/' || rem[i+1] == ':') {
		return false
	}
	return true
}

func isShortExplicitBearerEndTrailer(s string, pos int) bool {
	p := pos
	sawEscapedNL := false
	hadIndentAfterLastEscNL := false
	for p < len(s) {
		if isHorizontalOrVerticalSpace(s[p]) {
			if sawEscapedNL {
				hadIndentAfterLastEscNL = true
			}
			p++
			continue
		}
		if escAll := matchBearerEscapedSepLen(s[p:], true); escAll > 0 {
			if matchBearerEscapedSepLen(s[p:], false) == 0 {
				sawEscapedNL = true
				hadIndentAfterLastEscNL = false
			} else if sawEscapedNL {
				hadIndentAfterLastEscNL = true
			}
			p += escAll
			continue
		}
		break
	}
	if p < len(s) && s[p] == '\\' {
		q := p
		for q < len(s) && s[q] == '\\' {
			q++
		}
		if q < len(s) && s[q] == '"' {
			return true
		}
	}
	if sawEscapedNL && !hadIndentAfterLastEscNL && looksLikeHTTPHeaderPrefixAfterNewline(s[p:]) {
		return true
	}
	return p >= len(s) || s[p] == '\n' || s[p] == '\r' ||
		isExplicitBearerTrailerDelimiter(s[p])
}

func hasPrecedingFoldedExplicitAuthHeader(raw string, bStart int) bool {
	p := bStart
	for p > 0 && isHorizontalOrVerticalSpace(raw[p-1]) {
		p--
	}
	if p == 0 || (raw[p-1] != '\n' && raw[p-1] != '\r') {
		return false
	}
	lineEnd := p
	for lineEnd > 0 {
		ch := raw[lineEnd-1]
		if ch == '\n' || ch == '\r' || isHorizontalOrVerticalSpace(ch) {
			lineEnd--
			continue
		}
		break
	}
	if lineEnd < 2 || raw[lineEnd-1] != ':' {
		return false
	}
	return isHTTPAuthHeaderPrefixBeforeBearer(raw[:lineEnd])
}

func collectBearerTokenSpansWithShortExplicit(raw string, includeShortExplicit bool) []diagSpan {
	if raw == "" || (strings.IndexByte(raw, 'b') < 0 && strings.IndexByte(raw, 'B') < 0) {
		return nil
	}
	var spans []diagSpan
	for sc := newBearerIntroScanner(raw); ; {
		bStart, tokStart, ok := sc.next()
		if !ok {
			break
		}
		if sp, nextPos, ok := scanBearerTokenSpanFrom(raw, tokStart); ok {
			spans = append(spans, sp)
			sc.pos = nextPos
			continue
		}
		if includeShortExplicit &&
			((bStart > 0 && isHTTPAuthHeaderPrefixBeforeBearer(raw[:bStart])) ||
				hasPrecedingFoldedExplicitAuthHeader(raw, bStart)) {
			if tokEnd := scanSingleBearerTokenEnd(raw, tokStart); tokEnd > tokStart && isShortExplicitBearerEndTrailer(raw, tokEnd) {
				spans = append(spans, diagSpan{
					start: tokStart,
					end:   tokEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				sc.pos = tokEnd
			}
		}
	}
	return spans
}

func collectBearerTokenSpans(raw string) []diagSpan {
	return collectBearerTokenSpansWithShortExplicit(raw, true)
}

func collectLongBearerTokenSpans(raw string) []diagSpan {
	return collectBearerTokenSpansWithShortExplicit(raw, false)
}

func matchFoldedBearerQuotePrefixAt(s string, start int) (wordStart, leadQuoteBS int, quoted, ok bool) {
	if start >= len(s) {
		return 0, 0, false, false
	}
	bs := 0
	for start+bs < len(s) && s[start+bs] == '\\' {
		bs++
	}
	if (bs == 0 || isJSONEscapedQuoteBS(bs)) && start+bs < len(s) && s[start+bs] == '"' {
		quoted = true
		leadQuoteBS = bs
		wordStart = start + bs + 1
		for wordStart < len(s) && isHorizontalOrVerticalSpace(s[wordStart]) {
			wordStart++
		}
		return wordStart, leadQuoteBS, true, true
	}
	if bs > 0 {
		return 0, 0, false, false
	}
	return start, 0, false, true
}

func matchFoldedAuthHeaderBearerIntroAt(s string, leadWS int) (tokStart, leadQuoteBS int, quoted, ok bool) {
	wordStart, leadQuoteBS, quoted, ok := matchFoldedBearerQuotePrefixAt(s, leadWS)
	if !ok || wordStart >= len(s) {
		return 0, 0, false, false
	}
	tokStart, matched := matchBearerIntroAt(s, wordStart)
	return tokStart, leadQuoteBS, quoted, matched
}

func isJSONArrayElementsOnlyPrefixWithAuthState(s string, leadWS, bStart int, authArray pendingAuthArrayState) bool {
	if !authArray.active || bStart <= leadWS {
		return false
	}
	end := bStart
	for end > leadWS && isHorizontalOrVerticalSpace(s[end-1]) {
		end--
	}
	if end <= leadWS || s[end-1] != '"' {
		return false
	}
	valQuoteBS := countBackslashesBefore(s, end-1)
	if valQuoteBS > 0 && !isJSONEscapedQuoteBS(valQuoteBS) {
		return false
	}
	if !authArrayQuoteMatches(int(authArray.quoteBS), valQuoteBS) {
		return false
	}
	hasEscapedValQuote := valQuoteBS > 0
	cur := trimRightJSONWhitespaceEndFrom(s, end-1-valQuoteBS, leadWS, hasEscapedValQuote)
	if cur == leadWS {
		return int(authArray.distToLastDelim) < maxJSONAuthArrayLookbackBytes
	}
	if int(authArray.distToEOL)+cur >= maxJSONAuthArrayLookbackBytes {
		return false
	}
	minBound := leadWS
	for cur > minBound {
		if cur <= minBound || s[cur-1] != ',' {
			return false
		}
		elemEnd := trimRightJSONWhitespaceEndFrom(s, cur-1, minBound, hasEscapedValQuote)
		if elemEnd <= minBound || s[elemEnd-1] != '"' {
			return false
		}
		elemStart, ok := findPrevJSONArrayStringStart(s, elemEnd-1, hasEscapedValQuote, valQuoteBS, minBound)
		if !ok {
			return false
		}
		cur = trimRightJSONWhitespaceEndFrom(s, elemStart, minBound, hasEscapedValQuote)
	}
	return cur == leadWS
}

func isJSONArrayElementsOnlyPrefix(s string, leadWS, bStart int) bool {
	return isJSONArrayElementsOnlyPrefixWithAuthState(s, leadWS, bStart, pendingAuthArrayState{active: true, quoteBS: -1})
}

func canMatchFoldedBearerElementZero(
	allowPlainHeaderOnly bool,
	authArray pendingAuthArrayState,
	quotedStart, usedEscapedLeadWS bool,
	leadQuoteBS int,
) bool {
	switch {
	case allowPlainHeaderOnly:
		return !usedEscapedLeadWS || (quotedStart && leadQuoteBS > 0)
	case authArray.headerMode == pendingAuthHeaderQuotedOnly:
		return quotedStart && (!usedEscapedLeadWS || leadQuoteBS > 0)
	case authArray.headerMode == pendingAuthHeaderPlainQuotedOnly:
		return quotedStart && !usedEscapedLeadWS && leadQuoteBS == 0
	case authArray.headerMode == pendingAuthHeaderEscapedOnly:
		return quotedStart && isJSONEscapedQuoteBS(leadQuoteBS)
	}
	if authArray.active && quotedStart && int(authArray.distToLastDelim) < maxJSONAuthArrayLookbackBytes {
		return authArrayQuoteMatches(int(authArray.quoteBS), leadQuoteBS) && (!usedEscapedLeadWS || leadQuoteBS > 0)
	}
	return false
}

func collectFoldedAuthHeaderBearerSpansWithMode(line string, baseOff int, allowPlainHeaderOnly bool, authArray pendingAuthArrayState) []diagSpan {
	hasPendingHeader := allowPlainHeaderOnly || authArray.headerMode != pendingAuthHeaderNone
	if (!hasPendingHeader && !authArray.active) || line == "" || (strings.IndexByte(line, 'b') < 0 && strings.IndexByte(line, 'B') < 0) {
		return nil
	}
	leadWS := skipJSONArrayWhitespaceForward(line, 0, false)
	if leadWS >= len(line) {
		return nil
	}
	var out []diagSpan
	scanFrom := 0
	tokStart, leadQuoteBS, quotedStart, ok := matchFoldedAuthHeaderBearerIntroAt(line, leadWS)
	usedEscapedLeadWS := false
	if !ok {
		if leadEsc := skipJSONArrayWhitespaceForward(line, leadWS, true); leadEsc > leadWS {
			if tStart, lBS, qStart, escOK := matchFoldedAuthHeaderBearerIntroAt(line, leadEsc); escOK && qStart && isJSONEscapedQuoteBS(lBS) {
				tokStart, leadQuoteBS, quotedStart, ok = tStart, lBS, qStart, true
				usedEscapedLeadWS = true
			}
		}
	}
	if ok && tokStart < len(line) {
		if canMatchFoldedBearerElementZero(allowPlainHeaderOnly, authArray, quotedStart, usedEscapedLeadWS, leadQuoteBS) {
			if tokEnd := scanSingleBearerTokenEnd(line, tokStart); tokEnd > tokStart && isShortExplicitBearerEndTrailer(line, tokEnd) {
				out = append(out, diagSpan{
					start: baseOff + tokStart,
					end:   baseOff + tokEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				if !authArray.active {
					return out
				}
				scanFrom = tokEnd
			}
		}
	}
	if !authArray.active && hasPendingHeader {
		if bPos, openQuoteBS, bOK := findLeadingAuthArrayBracketFromPendingHeader(line, leadWS, allowPlainHeaderOnly, authArray.headerMode); bOK && bPos+1 < len(line) {
			sub := line[bPos+1:]
			subBase := baseOff + bPos + 1
			subState := pendingAuthArrayState{active: true, quoteBS: int32(openQuoteBS)}
			for sc := newBearerIntroScanner(sub); ; {
				bStart, tokStart, ok := sc.next()
				if !ok {
					break
				}
				if tokStart >= len(sub) || !isJSONArrayElementsOnlyPrefixWithAuthState(sub, 0, bStart, subState) {
					continue
				}
				if tokEnd := scanSingleBearerTokenEnd(sub, tokStart); tokEnd > tokStart && isShortExplicitBearerEndTrailer(sub, tokEnd) {
					out = append(out, diagSpan{
						start: subBase + tokStart,
						end:   subBase + tokEnd,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
					sc.pos = tokEnd
				}
			}
		}
	}
	if !authArray.active {
		return out
	}
	sc := newBearerIntroScanner(line)
	sc.pos = scanFrom
	for {
		bStart, tokStart, ok := sc.next()
		if !ok {
			break
		}
		if bStart <= leadWS || tokStart >= len(line) {
			continue
		}
		if !isJSONArrayElementsOnlyPrefixWithAuthState(line, leadWS, bStart, authArray) {
			continue
		}
		if tokEnd := scanSingleBearerTokenEnd(line, tokStart); tokEnd > tokStart && isShortExplicitBearerEndTrailer(line, tokEnd) {
			out = append(out, diagSpan{
				start: baseOff + tokStart,
				end:   baseOff + tokEnd,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
			sc.pos = tokEnd
		}
	}
	return out
}

func collectFoldedAuthHeaderBearerSpansWithBase(line string, baseOff int) []diagSpan {
	return collectFoldedAuthHeaderBearerSpansWithMode(line, baseOff, true, pendingAuthArrayState{active: true, quoteBS: -1})
}

func collectFoldedAuthHeaderBearerSpans(line string) []diagSpan {
	return collectFoldedAuthHeaderBearerSpansWithBase(line, 0)
}

func spanOverlapsAny(target diagSpan, spans []diagSpan) bool {
	for _, sp := range spans {
		if sp.start < target.end && target.start < sp.end {
			return true
		}
	}
	return false
}

func trimUncoveredBearerFoldSpan(fullLine string, cand diagSpan, existing []diagSpan) *diagSpan {
	if cand.start >= cand.end || spansCoverRange(existing, cand.start, cand.end) {
		return nil
	}
	if !spanOverlapsAny(cand, existing) {
		trimmed := cand
		return &trimmed
	}
	uncoveredStart := cand.start
	for {
		advanced := false
		for _, sp := range existing {
			if sp.start <= uncoveredStart && sp.end > uncoveredStart {
				uncoveredStart = sp.end
				advanced = true
			}
		}
		if !advanced {
			break
		}
	}
	if uncoveredStart > cand.start && uncoveredStart < cand.end {
		if gap := matchBearerFoldedGap(fullLine[uncoveredStart:cand.end]); gap > 0 {
			uncoveredStart += gap
		}
	}
	if uncoveredStart >= cand.end {
		return nil
	}
	trimmed := diagSpan{
		start: uncoveredStart,
		end:   cand.end,
		kind:  cand.kind,
		repl:  cand.repl,
	}
	if spanOverlapsAny(trimmed, existing) {
		return nil
	}
	return &trimmed
}

func collectWrappedBearerSpansWithExplicitAndDefer(line string, preparedSecrets []string, explicitBearer bool) (spans []diagSpan, foldActiveAtEOL bool, foldMinAtEOL uint8, deferSpan *diagSpan) {
	const bearerPrefix = "Bearer\n"
	rawCombined := bearerPrefix + line
	var out []diagSpan
	for _, sp := range collectLiteralSecretSpans(rawCombined, preparedSecrets) {
		if sp.start < len(bearerPrefix) && sp.end > len(bearerPrefix) {
			end := sp.end - len(bearerPrefix)
			if end == len(line) {
				foldActiveAtEOL = true
				foldMinAtEOL = 0
			}
			out = append(out, diagSpan{
				start: 0,
				end:   end,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
	}
	if tokStart, ok := matchBearerIntroAt(rawCombined, 0); ok {
		if sp, _, ok := scanBearerTokenSpanFrom(rawCombined, tokStart); ok && sp.end > len(bearerPrefix) {
			end := sp.end - len(bearerPrefix)
			if end == len(line) {
				foldActiveAtEOL = true
				foldMinAtEOL = 0
			}
			out = append(out, diagSpan{
				start: max(0, sp.start-len(bearerPrefix)),
				end:   end,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		} else {
			handledExplicit := false
			if explicitBearer {
				if tokEnd := scanSingleBearerTokenEnd(rawCombined, tokStart); tokEnd > tokStart && isShortExplicitBearerEndTrailer(rawCombined, tokEnd) {
					handledExplicit = true
					end := tokEnd - len(bearerPrefix)
					if end == len(line) && tokEnd > len(bearerPrefix) {
						foldActiveAtEOL = true
						foldMinAtEOL = uint8(max(0, 8-(tokEnd-tokStart)))
					}
					out = append(out, diagSpan{
						start: max(0, tokStart-len(bearerPrefix)),
						end:   end,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			}
			if !handledExplicit {
				if candSp, candEnd, tokBytes, ok := scanBearerTokenSpanMinBytesWithLen(rawCombined, tokStart, 1); ok && candEnd == len(rawCombined) && candEnd > len(bearerPrefix) {
					dStart := max(0, candSp.start-len(bearerPrefix))
					dEnd := candEnd - len(bearerPrefix)
					remMin := uint8(max(0, 8-tokBytes))
					foldActiveAtEOL = true
					foldMinAtEOL = remMin
					if remMin > 0 {
						cand := diagSpan{
							start: dStart,
							end:   dEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						}
						deferSpan = trimUncoveredBearerFoldSpan(line, cand, out)
					}
				}
			}
		}
	}
	return out, foldActiveAtEOL, foldMinAtEOL, deferSpan
}

func detectTrailingBearerFoldAtEOL(
	tail, fullLine string,
	tailOffset int,
	existingLineSpans []diagSpan,
	wrappedAllowFold bool,
	wrappedFoldMin uint8,
	wrappedDefer *diagSpan,
	authHeaderSpans []diagSpan,
	allowShortTrailingFold bool,
) (foldActive bool, foldMin uint8, deferFold *diagSpan) {
	for _, sp := range collectLongBearerTokenSpans(tail) {
		if sp.end == len(tail) {
			return true, 0, nil
		}
	}
	if wrappedAllowFold && wrappedFoldMin == 0 {
		return true, 0, nil
	}
	if !allowShortTrailingFold {
		return false, 0, nil
	}
	if wrappedAllowFold {
		return true, wrappedFoldMin, wrappedDefer
	}
	for _, sp := range authHeaderSpans {
		if sp.end == len(fullLine) && sp.end > sp.start {
			return true, uint8(max(0, 8-(sp.end-sp.start))), nil
		}
	}
	if strings.IndexByte(tail, 'b') < 0 && strings.IndexByte(tail, 'B') < 0 {
		return false, 0, nil
	}
	for sc := newBearerIntroScanner(tail); ; {
		_, tokStart, ok := sc.next()
		if !ok {
			break
		}
		sp, tokEnd, tokBytes, matched := scanBearerTokenSpanMinBytesWithLen(tail, tokStart, 1)
		if !matched {
			continue
		}
		if tokEnd == len(tail) {
			remMin := uint8(max(0, 8-tokBytes))
			if remMin == 0 {
				return true, 0, nil
			}
			absSpan := diagSpan{
				start: tailOffset + sp.start,
				end:   tailOffset + sp.end,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			}
			return true, remMin, trimUncoveredBearerFoldSpan(fullLine, absSpan, existingLineSpans)
		}
		if tokBytes >= 8 {
			sc.pos = tokEnd
		}
	}
	return false, 0, nil
}

func collectFoldedBearerContinuationSpanWithMin(line string, minBytes uint8) (span diagSpan, matched bool, segBytes int, endsAtEOL bool) {
	indent := skipFoldedBearerIndent(line)
	if indent == 0 || indent >= len(line) {
		return diagSpan{}, false, 0, false
	}
	curEnd := indent
	for curEnd < len(line) && isBearerTokenByte(line[curEnd]) {
		curEnd++
	}
	if curEnd == indent {
		return diagSpan{}, false, 0, false
	}
	segBytes = curEnd - indent
	for curEnd < len(line) && isFoldContinuationBoundary(line, curEnd) {
		gap := matchBearerFoldedGap(line[curEnd:])
		if gap == 0 {
			break
		}
		segStart := curEnd + gap
		segEnd := segStart
		for segEnd < len(line) && isBearerTokenByte(line[segEnd]) {
			segEnd++
		}
		if segEnd == segStart || !isFoldContinuationBoundary(line, segEnd) {
			break
		}
		segBytes += segEnd - segStart
		curEnd = segEnd
	}
	if !isFoldContinuationBoundary(line, curEnd) {
		return diagSpan{}, false, 0, false
	}
	endsAtEOL = curEnd == len(line)
	span = diagSpan{
		start: indent,
		end:   curEnd,
		kind:  diagSpanCred,
		repl:  "[REDACTED]",
	}
	if segBytes >= int(max(1, minBytes)) {
		return span, true, segBytes, endsAtEOL
	}
	if endsAtEOL {
		return span, false, segBytes, true
	}
	return diagSpan{}, false, 0, false
}

func isBearerTrailerSpaceOnly(s string) bool {
	for i := 0; i < len(s); {
		if isHorizontalOrVerticalSpace(s[i]) || s[i] == '\r' || s[i] == '\n' {
			i++
			continue
		}
		if s[i] == '\\' {
			if escLen := matchBearerEscapedSepLen(s[i:], true); escLen > 0 {
				i += escLen
				continue
			}
		}
		return false
	}
	return true
}

func rawNonPEMTail(line string) string {
	if !strings.Contains(line, "-----") {
		return line
	}
	locs := reDiagPEMEnd.FindAllStringIndex(line, -1)
	if len(locs) == 0 {
		return line
	}
	return line[locs[len(locs)-1][1]:]
}

func trimRightHTTPWhitespaceEnd(s string, end int) int {
	for end > 0 && isHorizontalOrVerticalSpace(s[end-1]) {
		end--
	}
	return end
}

func hasSuffixEqualFoldASCII(s string, end int, lowerSuffix string) bool {
	if end < len(lowerSuffix) {
		return false
	}
	off := end - len(lowerSuffix)
	for i := 0; i < len(lowerSuffix); i++ {
		b := s[off+i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lowerSuffix[i] {
			return false
		}
	}
	return true
}

func countBackslashesBefore(s string, idx int) int {
	bs := 0
	for idx-bs > 0 && s[idx-1-bs] == '\\' {
		bs++
	}
	return bs
}

func trimRightJSONWhitespaceEndFrom(s string, end, minIdx int, allowEscapedWS bool) int {
	for end > minIdx {
		b := s[end-1]
		if isHorizontalOrVerticalSpace(b) || b == '\r' || b == '\n' {
			end--
			continue
		}
		if allowEscapedWS && end-2 >= minIdx && (b == 'n' || b == 'r' || b == 't') && s[end-2] == '\\' {
			if countBackslashesBefore(s, end-1)%2 == 1 {
				end -= 2
				continue
			}
		}
		break
	}
	return end
}

type jsonEscapedQuoteKind uint8

const (
	jsonEscapedQuoteInvalid jsonEscapedQuoteKind = iota
	jsonEscapedQuoteClose
	jsonEscapedQuoteInner
)

func classifyJSONEscapedQuoteBS(bs, valQuoteBS int) jsonEscapedQuoteKind {
	if valQuoteBS <= 0 {
		if bs%2 == 0 {
			return jsonEscapedQuoteClose
		}
		return jsonEscapedQuoteInvalid
	}
	if !isJSONEscapedQuoteBS(valQuoteBS) || bs%2 == 0 || bs < valQuoteBS {
		return jsonEscapedQuoteInvalid
	}
	period := 2 * (valQuoteBS + 1)
	if (bs-valQuoteBS)%period == 0 {
		return jsonEscapedQuoteClose
	}
	innerBS := 2*valQuoteBS + 1
	if bs >= innerBS && (bs-innerBS)%period == 0 {
		return jsonEscapedQuoteInner
	}
	return jsonEscapedQuoteInvalid
}

func findPrevJSONArrayStringStart(s string, closeQuoteIdx int, hasEscapedValQuote bool, valQuoteBS, minBound int) (int, bool) {
	if closeQuoteIdx < minBound {
		return -1, false
	}
	bsClose := countBackslashesBefore(s, closeQuoteIdx)
	checkBS := 0
	if hasEscapedValQuote {
		checkBS = valQuoteBS
	}
	if classifyJSONEscapedQuoteBS(bsClose, checkBS) != jsonEscapedQuoteClose {
		return -1, false
	}
	for i := closeQuoteIdx - bsClose - 1; i >= minBound; i-- {
		if s[i] == '\n' {
			return -1, false
		}
		if s[i] != '"' {
			continue
		}
		bsOpen := countBackslashesBefore(s, i)
		if hasEscapedValQuote {
			if bsOpen == valQuoteBS {
				return i - bsOpen, true
			}
			if classifyJSONEscapedQuoteBS(bsOpen, checkBS) == jsonEscapedQuoteInner {
				continue
			}
			return -1, false
		}
		if bsOpen%2 == 0 {
			return i, true
		}
	}
	return -1, false
}

func unwrapJSONArrayPrefixBeforeQuoteWithBracket(prefix string, end int, hasEscapedValQuote bool, valQuoteBS int) (headerEnd, bracketIdx int) {
	end = trimRightJSONWhitespaceEndFrom(prefix, end, 0, hasEscapedValQuote)
	minBound := max(0, end-maxJSONAuthArrayLookbackBytes)
	cur := end
	for cur > minBound {
		cur = trimRightJSONWhitespaceEndFrom(prefix, cur, minBound, hasEscapedValQuote)
		if cur <= minBound {
			break
		}
		if prefix[cur-1] == '[' {
			return trimRightJSONWhitespaceEndFrom(prefix, cur-1, 0, hasEscapedValQuote), cur - 1
		}
		if prefix[cur-1] != ',' {
			break
		}
		elemEnd := trimRightJSONWhitespaceEndFrom(prefix, cur-1, minBound, hasEscapedValQuote)
		if elemEnd <= minBound || prefix[elemEnd-1] != '"' {
			break
		}
		elemStart, ok := findPrevJSONArrayStringStart(prefix, elemEnd-1, hasEscapedValQuote, valQuoteBS, minBound)
		if !ok {
			break
		}
		cur = elemStart
	}
	return end, -1
}

func isHTTPAuthHeaderPrefixBeforeBearerWithBracket(prefix string) (ok bool, bracketIdx int) {
	end := trimRightHTTPWhitespaceEnd(prefix, len(prefix))
	hasEscapedValQuote := false
	hasPlainValQuote := false
	bracketIdx = -1
	if end >= 1 && prefix[end-1] == '"' {
		qEnd := end - 1
		bs := 0
		for qEnd > 0 && prefix[qEnd-1] == '\\' {
			qEnd--
			bs++
		}
		hasEscapedValQuote = isJSONEscapedQuoteBS(bs)
		hasPlainValQuote = bs == 0
		if hasEscapedValQuote || hasPlainValQuote {
			end, bracketIdx = unwrapJSONArrayPrefixBeforeQuoteWithBracket(prefix, qEnd, hasEscapedValQuote, bs)
		} else {
			end = trimRightHTTPWhitespaceEnd(prefix, qEnd)
		}
	}
	if end == 0 {
		return false, -1
	}
	sep := prefix[end-1]
	if sep != ':' && sep != '=' {
		return false, -1
	}
	end = trimRightHTTPWhitespaceEnd(prefix, end-1)
	if (hasEscapedValQuote || sep == ':') && end >= 2 && prefix[end-2] == '\\' && prefix[end-1] == '"' {
		innerEnd := end - 1
		for innerEnd > 0 && prefix[innerEnd-1] == '\\' {
			innerEnd--
		}
		if hasSuffixEqualFoldASCII(prefix, innerEnd, `\"proxy-authorization`) ||
			hasSuffixEqualFoldASCII(prefix, innerEnd, `\"authorization`) ||
			hasSuffixEqualFoldASCII(prefix, innerEnd, `"proxy-authorization`) ||
			hasSuffixEqualFoldASCII(prefix, innerEnd, `"authorization`) {
			return true, bracketIdx
		}
		return false, -1
	}
	if (hasPlainValQuote || sep == ':') && end >= 1 && prefix[end-1] == '"' {
		innerEnd := end - 1
		if hasSuffixEqualFoldASCII(prefix, innerEnd, `"proxy-authorization`) ||
			hasSuffixEqualFoldASCII(prefix, innerEnd, `"authorization`) {
			return true, bracketIdx
		}
		return false, -1
	}
	matchKey := func(key string) bool {
		if !hasSuffixEqualFoldASCII(prefix, end, key) {
			return false
		}
		idx := end - len(key)
		if idx == 0 {
			return true
		}
		prev := prefix[idx-1]
		return !isASCIIWordByte(prev) && prev != '-'
	}
	if matchKey("proxy-authorization") || matchKey("authorization") || (sep == '=' && matchKey("auth")) {
		return true, bracketIdx
	}
	return false, -1
}

func isHTTPAuthHeaderPrefixBeforeBearer(prefix string) bool {
	ok, _ := isHTTPAuthHeaderPrefixBeforeBearerWithBracket(prefix)
	return ok
}

func overlappingSpanDisarmsPendingBearer(rawTail string, bStart, bEnd int, sp diagSpan) bool {
	if sp.start >= bEnd || sp.end <= bStart {
		return false
	}
	if sp.end > bEnd && !isBearerTrailerSpaceOnly(rawTail[bEnd:sp.end]) {
		return true
	}
	if sp.end < bEnd {
		// Partial overlap stopping before the end of "Bearer" (e.g. "Bear", "Authorization: Bear",
		// ": \"Bear", "foo: Bear") leaves part of "Bearer" unredacted and must keep pendingBearer armed.
		return false
	}
	if sp.start > bStart {
		// Strict suffix inside "Bearer" (plus optional trailing whitespace, e.g. "earer" or "earer ")
		// leaves part of "Bearer" unredacted and preserves pendingBearer.
		return false
	}
	return bStart == 0 || !isHTTPAuthHeaderPrefixBeforeBearer(rawTail[:bStart])
}

func pendingBearerHeaderSurvives(
	rawTail, clean string,
	preparedSecrets, redactedExporterForms []string,
	extraConsumedSpans ...diagSpan,
) bool {
	if (strings.IndexByte(clean, 'b') >= 0 || strings.IndexByte(clean, 'B') >= 0) && reDiagPendingBearerLine.MatchString(clean) {
		return true
	}
	if strings.IndexByte(rawTail, 'b') < 0 && strings.IndexByte(rawTail, 'B') < 0 {
		return false
	}
	m := reDiagPendingBearerLine.FindStringSubmatchIndex(rawTail)
	if len(m) < 4 {
		return false
	}
	bStart, bEnd := m[2], m[3]
	for _, sp := range extraConsumedSpans {
		if sp.start < bEnd && sp.end > bStart {
			return false
		}
	}
	for _, sp := range collectStructuralCredentialSpans(rawTail, true) {
		if sp.start < bEnd && sp.end > bStart {
			return false
		}
	}
	for _, sp := range collectLiteralSecretSpans(rawTail, preparedSecrets) {
		if overlappingSpanDisarmsPendingBearer(rawTail, bStart, bEnd, sp) {
			return false
		}
	}
	for _, sp := range collectExporterIDSpans(rawTail, redactedExporterForms) {
		if overlappingSpanDisarmsPendingBearer(rawTail, bStart, bEnd, sp) {
			return false
		}
	}
	return true
}

func sanitizePEMLineWithPendingBearer(line string, inPEMBlock, pendingBearer bool, preparedSecrets, redactedExporterForms []string) (clean string, nextInBlock, nextPendingBearer, suppress bool) {
	clean, nextInBlock, nextPendingBearer, _, suppress = sanitizePEMLineWithPendingState(line, inPEMBlock, pendingBearer, false, preparedSecrets, redactedExporterForms)
	return clean, nextInBlock, nextPendingBearer, suppress
}

func sanitizePEMLineWithPendingState(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	preparedSecrets, redactedExporterForms []string,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold, suppress bool) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, _, suppress = sanitizePEMLineWithFullPendingState(
		line, inPEMBlock, pendingBearer, pendingBearerFold, diagOpenQuoteNone, preparedSecrets, redactedExporterForms,
	)
	return clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, suppress
}

func sanitizePEMLineWithFullPendingState(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	preparedSecrets, redactedExporterForms []string,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	return sanitizePEMLineWithFullPendingStateAndExtraCredSpans(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, pendingQuotedSecret,
		preparedSecrets, redactedExporterForms, nil,
	)
}

func sanitizePEMLineWithFullPendingStateAndExtraCredSpans(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	return sanitizePEMLineWithLogfmtPendingStateAndExtraCredSpans(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, pendingQuotedSecret,
		pendingQuotedSecret == diagOpenQuoteEscapedLogfmt,
		preparedSecrets, redactedExporterForms, extraCredSpans,
	)
}

func sanitizePEMLineWithLogfmtPendingStateAndExtraCredSpans(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	return sanitizePEMLineWithLogfmtAndExplicitBearer(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, false, false,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms, extraCredSpans,
	)
}

func sanitizePEMLineWithLogfmtAndExplicitBearer(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold, entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	return sanitizePEMLineWithLogfmtAndExplicitBearerAndAuthArray(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, entryExplicitBearer, entryExplicitAuthHeaderOnly, pendingAuthArrayState{},
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms, extraCredSpans,
	)
}

func sanitizePEMLineWithLogfmtAndExplicitBearerAndAuthArray(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold, entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextQuotedSecret, suppress, _, _, _ = sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
		line,
		inPEMBlock,
		pendingBearer,
		pendingBearerFold,
		entryExplicitBearer,
		entryExplicitAuthHeaderOnly,
		entryExplicitAuthArray,
		pendingQuotedSecret,
		pendingLogfmtQuoted,
		preparedSecrets,
		redactedExporterForms,
		extraCredSpans,
		false,
		true,
	)
	return clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextQuotedSecret, suppress
}

func downgradePEMSpansOverlappingExtra(spans, extraCredSpans []diagSpan) {
	if len(extraCredSpans) == 0 {
		return
	}
	hasPEM := false
	for i := range spans {
		if spans[i].kind == diagSpanPEM {
			hasPEM = true
			break
		}
	}
	if !hasPEM {
		return
	}
	mergedExtra := mergeSortedDiagIntervals(slices.Clone(extraCredSpans))
	if len(mergedExtra) == 0 {
		return
	}
	for i := range spans {
		if spans[i].kind != diagSpanPEM {
			continue
		}
		spStart, spEnd := spans[i].start, spans[i].end
		idx, _ := slices.BinarySearchFunc(mergedExtra, spStart, func(ex diagSpan, target int) int {
			if ex.end <= target {
				return -1
			}
			return 1
		})
		if idx < len(mergedExtra) && mergedExtra[idx].start < spEnd && spStart < mergedExtra[idx].end {
			spans[i].kind = diagSpanCred
			spans[i].repl = "[REDACTED]"
		}
	}
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool) {
	return sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		false,
	)
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool) {
	return sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixFullOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM,
		true,
	)
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixFullOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM bool,
	allowFreshRecord bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextQuotedSecret, suppress, leadExitLogfmt, hasLeadRedacted, _ = sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixAndRawOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM,
		allowFreshRecord,
	)
	return clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextQuotedSecret, suppress, leadExitLogfmt, hasLeadRedacted
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixAndRawOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM bool,
	allowFreshRecord bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	return sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, false, false, pendingAuthArrayState{},
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM,
		allowFreshRecord,
	)
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold, entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM bool,
	allowFreshRecord bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	var nextFold bool
	clean, nextInBlock, nextPendingBearer, nextFold, _, _, _, _, nextQuotedSecret, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut = sanitizePEMLineWithExplicitFoldMinOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, 0, entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM, allowFreshRecord, true, true,
	)
	return clean, nextInBlock, nextPendingBearer, nextFold, nextQuotedSecret, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut
}

func sanitizePEMLineWithExplicitFoldMinOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextPendingBearerFoldMin uint8, continuedPrevFold bool, deferShortFold *diagSpan, resolvedShortFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	if inPEMBlock {
		endLoc := reDiagPEMEnd.FindStringIndex(line)
		if endLoc == nil {
			return "", true, false, false, 0, false, nil, false, pendingQuotedSecret, true, false, false, ""
		}
		rem := line[endLoc[1]:]
		if rem == "" {
			return "", false, false, false, 0, false, nil, false, pendingQuotedSecret, true, false, false, ""
		}
		extraOverlapsEnd := false
		if preferExtraCredOverPEM {
			for _, ex := range extraCredSpans {
				if ex.start < endLoc[1] && ex.end > 0 {
					extraOverlapsEnd = true
					break
				}
			}
		}
		shiftedExtra := shiftDiagSpansByOffset(extraCredSpans, endLoc[1])
		cleanRem, nextIn, nextBearer, nextFold, nextFoldMin, _, remDefer, remResolved, nextQuote, sup, leadExit, hasLead, subLeadRaw := sanitizePEMLineWithExplicitFoldMinOpts(
			rem, false, false, false, 0, false, false, pendingAuthArrayState{}, pendingQuotedSecret,
			pendingLogfmtQuoted || pendingQuotedSecret == diagOpenQuoteEscapedLogfmt,
			preparedSecrets, redactedExporterForms, shiftedExtra, preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold,
		)
		if remDefer != nil {
			shifted := diagSpan{
				start: remDefer.start + endLoc[1],
				end:   remDefer.end + endLoc[1],
				kind:  remDefer.kind,
				repl:  remDefer.repl,
			}
			remDefer = &shifted
		}
		leadRaw := ""
		if hasLead && subLeadRaw != "" {
			leadRaw = line[:endLoc[1]] + subLeadRaw
		}
		if extraOverlapsEnd && !sup && !strings.HasPrefix(cleanRem, "[REDACTED]") && !strings.HasPrefix(cleanRem, "[REDACTED_PRIVATE_KEY]") {
			cleanRem = "[REDACTED]" + cleanRem
			if !hasLead {
				hasLead = true
				leadExit = pendingLogfmtQuoted || pendingQuotedSecret == diagOpenQuoteEscapedLogfmt
				leadRaw = line[:endLoc[1]]
			}
		}
		return cleanRem, nextIn, nextBearer, nextFold, nextFoldMin, false, remDefer, remResolved, nextQuote, sup, leadExit, hasLead, leadRaw
	}
	if pendingQuotedSecret != diagOpenQuoteNone {
		inPendingLogfmt, isFreshRecord := computeEffEntryLogfmtWithFreshRecordCheck(line, false, pendingQuotedSecret, pendingLogfmtQuoted, allowFreshRecord)
		if isFreshRecord {
			pendingQuotedSecret = diagOpenQuoteNone
		} else {
			if strings.TrimSpace(line) == "" {
				if len(extraCredSpans) > 0 {
					clean, leadRaw, hasLead := applyDiagRedactionSpansWithLeadMarker(line, extraCredSpans)
					return clean, false, false, false, 0, false, nil, false, pendingQuotedSecret, false, hasLead && inPendingLogfmt, hasLead, leadRaw
				}
				return line, false, false, false, 0, false, nil, false, pendingQuotedSecret, false, false, false, ""
			}
			contEnd := len(line)
			tailStart := -1
			nextContQuote := pendingQuotedSecret
			closedInnerViaJSONEscapedQuote := false
			var extraTailCredSpans []diagSpan
			if pendingQuotedSecret.isEscaped() {
				escRel := findClosingJSONEscapedQuote(line)
				bareRel := findEscapedQuoteOuterCloseFallback(line, pendingQuotedSecret == diagOpenQuoteEscapedLogfmt)
				if escRel >= 0 && (bareRel < 0 || escRel <= bareRel) {
					contEnd = escRel
					tailStart = escRel + 2
					nextContQuote = diagOpenQuoteNone
					closedInnerViaJSONEscapedQuote = true
				} else if bareRel >= 0 {
					contEnd = bareRel
					tailStart = bareRel + 1
					nextContQuote = diagOpenQuoteNone
					if pendingQuotedSecret == diagOpenQuoteEscapedLogfmt && tailStart < len(line) && (line[tailStart] == ' ' || line[tailStart] == '\t') {
						lineNoCR := strings.TrimSuffix(line, "\r")
						if okTail, _, tailCreds := parseLogfmtTailAndCollectSpans(lineNoCR, tailStart, 0); okTail && len(tailCreds) > 0 {
							extraTailCredSpans = tailCreds
						}
					}
				}
			} else if endRel := findClosingDoubleQuoteOnLine(line); endRel >= 0 {
				contEnd = endRel
				tailStart = endRel + 1
				nextContQuote = diagOpenQuoteNone
			}
			pemSpans, pemNextIn := collectPEMLineSpans(line[:contEnd])
			if pemNextIn {
				var cSpans []diagSpan
				if pemSpans[0].start > 0 {
					cSpans = append(cSpans, diagSpan{start: 0, end: pemSpans[0].start, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				cSpans = append(cSpans, pemSpans...)
				for _, sp := range extraCredSpans {
					if sp.start < contEnd {
						cSpans = append(cSpans, diagSpan{
							start: sp.start,
							end:   min(contEnd, sp.end),
							kind:  sp.kind,
							repl:  sp.repl,
						})
					}
				}
				if preferExtraCredOverPEM {
					downgradePEMSpansOverlappingExtra(cSpans, extraCredSpans)
				}
				clean, leadRaw, hasLead := applyDiagRedactionSpansWithLeadMarker(line[:contEnd], cSpans)
				return clean, true, false, false, 0, false, nil, false, pendingQuotedSecret, false, hasLead && inPendingLogfmt, hasLead, leadRaw
			}
			var spans []diagSpan
			if contEnd > 0 {
				spans = append(spans, diagSpan{start: 0, end: contEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			spans = append(spans, pemSpans...)
			// Collect registered literal secrets and exporter IDs across the full original line
			// before closing-quote tail parsing so matches crossing contEnd..tailStart stay redacted.
			spans = append(spans, collectLiteralSecretSpans(line, preparedSecrets)...)
			spans = append(spans, collectExporterIDSpans(line, redactedExporterForms)...)
			spans = append(spans, extraCredSpans...)
			spans = append(spans, extraTailCredSpans...)
			tailEntryInLogfmt := pendingQuotedSecret == diagOpenQuoteEscapedLogfmt && closedInnerViaJSONEscapedQuote
			if tailStart < 0 || tailStart >= len(line) {
				if preferExtraCredOverPEM {
					downgradePEMSpansOverlappingExtra(spans, extraCredSpans)
				}
				clean, leadRaw, hasLead := applyDiagRedactionSpansWithLeadMarker(line, spans)
				exitLogfmt := tailEntryInLogfmt
				if tailStart < 0 {
					exitLogfmt = inPendingLogfmt
				}
				return clean, false, false, false, 0, false, nil, false, nextContQuote, false, hasLead && exitLogfmt, hasLead, leadRaw
			}
			tailSlice := line[tailStart:]
			tailOffset := tailStart
			if contEnd < tailStart && startsWithQuotedDiagSecretPrefix(line[contEnd:], tailStart-contEnd == 2) {
				tailSlice = line[contEnd:]
				tailOffset = contEnd
			}
			tailPEMSpans, tailNextIn := collectPEMLineSpans(tailSlice)
			for _, sp := range tailPEMSpans {
				spans = append(spans, diagSpan{
					start: sp.start + tailOffset,
					end:   sp.end + tailOffset,
					kind:  sp.kind,
					repl:  sp.repl,
				})
			}
			tailCredSpans, tailQuote := collectStructuralCredentialSpansWithEntryState(tailSlice, false, tailEntryInLogfmt)
			for _, sp := range tailCredSpans {
				spans = append(spans, diagSpan{
					start: sp.start + tailOffset,
					end:   sp.end + tailOffset,
					kind:  sp.kind,
					repl:  sp.repl,
				})
			}
			if preferExtraCredOverPEM {
				downgradePEMSpansOverlappingExtra(spans, extraCredSpans)
			}
			cleanLine, leadRaw, hasLead := applyDiagRedactionSpansWithLeadMarker(line, spans)
			// Model pending entry quote transitions at tailStart so non-logfmt prefixes before
			// the closing quote do not trigger invalid logfmt, while closed logfmt quotes keep expectSpace.
			var leadExit bool
			if hasLead {
				switch {
				case !inPendingLogfmt:
					leadExit = false
				case len(leadRaw) < tailStart:
					leadExit = true
				default:
					leadExit = stepLogfmtFromPendingQuoteCloseTail(
						leadRaw[tailStart:],
						pendingQuotedSecret,
						true,
						closedInnerViaJSONEscapedQuote,
					)
				}
			}
			if tailNextIn {
				return cleanLine, true, false, false, 0, false, nil, false, tailQuote, false, leadExit, hasLead, leadRaw
			}
			rawTail := rawNonPEMTail(line)
			nextTailPend := pendingBearerHeaderSurvives(rawTail, cleanLine, preparedSecrets, redactedExporterForms)
			var nextTailFold bool
			var nextTailFoldMin uint8
			var nextTailDefer *diagSpan
			if !nextTailPend {
				rawTailTail := rawNonPEMTail(line[tailStart:])
				tailTailOff := len(line) - len(rawTailTail)
				var tailSpansInTail []diagSpan
				if tailTailOff >= tailOffset {
					for _, sp := range tailCredSpans {
						absStart := sp.start + tailOffset
						absEnd := sp.end + tailOffset
						if absEnd > tailTailOff {
							tailSpansInTail = append(tailSpansInTail, diagSpan{
								start: absStart,
								end:   absEnd,
								kind:  sp.kind,
								repl:  sp.repl,
							})
						}
					}
				}
				nextTailFold, nextTailFoldMin, nextTailDefer = detectTrailingBearerFoldAtEOL(rawTailTail, line, tailTailOff, tailSpansInTail, false, 0, nil, nil, allowShortTrailingFold)
			}
			return cleanLine, false, nextTailPend, nextTailFold, nextTailFoldMin, false, nextTailDefer, false, tailQuote, false, leadExit, hasLead, leadRaw
		}
	}
	if trimRightJSONWhitespaceEndFrom(line, len(line), 0, false) == 0 {
		spans := collectLiteralSecretSpans(line, preparedSecrets)
		spans = append(spans, collectExporterIDSpans(line, redactedExporterForms)...)
		if len(extraCredSpans) > 0 {
			spans = append(spans, extraCredSpans...)
		} else {
			structSpans, _ := collectStructuralCredentialSpansWithEntryState(line, true, false)
			spans = append(spans, structSpans...)
		}
		if preferExtraCredOverPEM {
			downgradePEMSpansOverlappingExtra(spans, extraCredSpans)
		}
		var leadRaw string
		clean, leadRaw, hasLeadRedacted = applyDiagRedactionSpansWithLeadMarker(line, spans)
		return clean, false, pendingBearer, false, 0, false, nil, false, diagOpenQuoteNone, false, hasLeadRedacted && stepLogfmtQuotedSlice(leadRaw, pendingLogfmtQuoted, allowFreshRecord), hasLeadRedacted, leadRaw
	}

	spans, nextIn := collectPEMLineSpans(line)
	entryLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(line, false, pendingQuotedSecret, pendingLogfmtQuoted, allowFreshRecord)
	credSpans, trailingQuoteKind := collectCollectorCredentialSpansWithEntryState(line, preparedSecrets, false, entryLogfmt)
	spans = append(spans, credSpans...)
	var wrappedSpans []diagSpan
	wrappedAllowFold := false
	var wrappedFoldMin uint8
	var wrappedDeferFold *diagSpan
	var authHeaderSpans []diagSpan
	switch {
	case pendingBearerFold:
		if foldSpan, ok, segBytes, endsAtEOL := collectFoldedBearerContinuationSpanWithMin(line, pendingBearerFoldMin); ok {
			wrappedSpans = append(wrappedSpans, foldSpan)
			wrappedAllowFold = endsAtEOL
			wrappedFoldMin = 0
			spans = append(spans, foldSpan)
			resolvedShortFold = true
			continuedPrevFold = true
		} else if endsAtEOL && segBytes > 0 {
			wrappedAllowFold = true
			wrappedFoldMin = uint8(max(1, int(pendingBearerFoldMin)-segBytes))
			wrappedDeferFold = trimUncoveredBearerFoldSpan(line, foldSpan, spans)
			continuedPrevFold = true
		} else if pendingBearer {
			wrappedSpans, wrappedAllowFold, wrappedFoldMin, wrappedDeferFold = collectWrappedBearerSpansWithExplicitAndDefer(line, preparedSecrets, entryExplicitBearer)
			spans = append(spans, wrappedSpans...)
		}
	case pendingBearer:
		wrappedSpans, wrappedAllowFold, wrappedFoldMin, wrappedDeferFold = collectWrappedBearerSpansWithExplicitAndDefer(line, preparedSecrets, entryExplicitBearer)
		spans = append(spans, wrappedSpans...)
	case entryExplicitAuthHeaderOnly || entryExplicitAuthArray.active || entryExplicitAuthArray.headerMode != pendingAuthHeaderNone:
		authHeaderSpans = collectFoldedAuthHeaderBearerSpansWithMode(line, 0, entryExplicitAuthHeaderOnly, entryExplicitAuthArray)
		spans = append(spans, authHeaderSpans...)
	}
	spans = append(spans, collectExporterIDSpans(line, redactedExporterForms)...)
	spans = append(spans, extraCredSpans...)
	if preferExtraCredOverPEM {
		downgradePEMSpansOverlappingExtra(spans, extraCredSpans)
	}
	var leadRaw string
	clean, leadRaw, hasLeadRedacted = applyDiagRedactionSpansWithLeadMarker(line, spans)
	if clean == "" {
		return "", nextIn, false, false, 0, false, nil, false, diagOpenQuoteNone, true, false, false, ""
	}
	leadExitLogfmt = hasLeadRedacted && stepLogfmtQuotedSlice(leadRaw, entryLogfmt, allowFreshRecord)
	if nextIn {
		return clean, true, false, false, 0, continuedPrevFold, nil, resolvedShortFold, trailingQuoteKind, false, leadExitLogfmt, hasLeadRedacted, leadRaw
	}
	tail := rawNonPEMTail(line)
	tailOffset := len(line) - len(tail)
	var tailWrappedSpans []diagSpan
	for _, sp := range wrappedSpans {
		if sp.end > tailOffset {
			tailWrappedSpans = append(tailWrappedSpans, diagSpan{
				start: max(0, sp.start-tailOffset),
				end:   sp.end - tailOffset,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
	}
	nextPendingBearer = pendingBearerHeaderSurvives(tail, clean, preparedSecrets, redactedExporterForms, tailWrappedSpans...)
	if !nextPendingBearer && allowSpaceOnlyContinuation && pendingBearer && isBearerTrailerSpaceOnly(line) {
		nextPendingBearer = true
	}
	nextPendingBearerFold, nextPendingBearerFoldMin, deferShortFold = detectTrailingBearerFoldAtEOL(tail, line, tailOffset, spans, wrappedAllowFold, wrappedFoldMin, wrappedDeferFold, authHeaderSpans, allowShortTrailingFold)
	return clean, false, nextPendingBearer, nextPendingBearerFold, nextPendingBearerFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, trailingQuoteKind, false, leadExitLogfmt, hasLeadRedacted, leadRaw
}

var (
	reDiagPEMBegin                     = regexp.MustCompile(`(?i)-----BEGIN [^\r\n-]*PRIVATE KEY-----`)
	reDiagPEMEnd                       = regexp.MustCompile(`(?i)-----END [^\r\n-]*PRIVATE KEY-----`)
	reDiagPEMBlock                     = regexp.MustCompile(`-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----`)
	reDiagPEMPrefix                    = regexp.MustCompile(`-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*`)
	reDiagJSONSecretEscapedPrefix      = regexp.MustCompile(`(\\"(?:private_key|private_key_id|client_secret|client_email|client_id|refresh_token|access_token|id_token|credentials_json|audience)\\"\s*:\s*\\")`)
	reDiagJSONSecretPlainPrefix        = regexp.MustCompile(`("(?:private_key|private_key_id|client_secret|client_email|client_id|refresh_token|access_token|id_token|credentials_json|audience)"\s*:\s*")`)
	reDiagUnsupportedTypeEscapedPrefix = regexp.MustCompile(`((?:unsupported(?:\s+credentials)?\s+type|unknown\s+credentials\s+type|has\s+unsupported\s+type)\s+)\\"`)
	reDiagUnsupportedTypePlainPrefix   = regexp.MustCompile(`((?:unsupported(?:\s+credentials)?\s+type|unknown\s+credentials\s+type|has\s+unsupported\s+type)\s+)"`)
	reDiagCredFileQuotedEscapedPrefix  = regexp.MustCompile(`((?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?\s+)\\"`)
	reDiagCredFileQuotedPlainPrefix    = regexp.MustCompile(`((?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?\s+)"`)
	reDiagOverlongOpenEscaped          = regexp.MustCompile(`(?:\\"(?:private_key|private_key_id|client_secret|client_email|client_id|refresh_token|access_token|id_token|credentials_json|audience)\\"\s*:\s*|(?:unsupported(?:\s+credentials)?\s+type|unknown\s+credentials\s+type|has\s+unsupported\s+type|(?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?)\s+)\\"$`)
	reDiagOverlongOpenPlain            = regexp.MustCompile(`(?:"(?:private_key|private_key_id|client_secret|client_email|client_id|refresh_token|access_token|id_token|credentials_json|audience)"\s*:\s*|(?:unsupported(?:\s+credentials)?\s+type|unknown\s+credentials\s+type|has\s+unsupported\s+type|(?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?)\s+)"$`)
	reDiagPathOpPrefix                 = regexp.MustCompile(`(?:open|lstat|stat|CreateFile|(?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?)\s+`)
	reDiagPendingBearerLine            = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.~+/-]|\\+[nrtfv]|\\+u000[9a-dA-D])(Bearer)(?:[ \t\v\f\r]|\\+[nrtfv]|\\+u000[9a-dA-D])*$`)
)

func collectCollectorCredentialSecrets(creds bigqueryexporter.CredentialsConfig, extraSecrets ...string) []string {
	seen := make(map[string]struct{})
	addQuoted := func(v string) {
		if len(v) < 4 {
			return
		}
		if q := strconv.Quote(v); len(q) >= 2 {
			inner := q[1 : len(q)-1]
			if len(inner) >= 4 {
				seen[inner] = struct{}{}
				// Zap double-encodes newlines and quotes inside its JSON error strings.
				if q2 := strconv.Quote(inner); len(q2) >= 2 {
					inner2 := q2[1 : len(q2)-1]
					if len(inner2) >= 4 {
						seen[inner2] = struct{}{}
					}
				}
			}
		}
	}
	addVariants := func(v string) {
		if len(v) < 4 {
			return
		}
		seen[v] = struct{}{}
		addQuoted(v)
		if strings.ContainsAny(v, "\r\n") {
			lf := strings.ReplaceAll(v, "\r\n", "\n")
			if len(lf) >= 4 {
				seen[lf] = struct{}{}
				addQuoted(lf)
			}
			if strings.ContainsRune(lf, '\n') {
				crlf := strings.ReplaceAll(lf, "\n", "\r\n")
				if len(crlf) >= 4 {
					seen[crlf] = struct{}{}
					addQuoted(crlf)
				}
			}
		}
	}
	addLiteral := func(s string) {
		if len(s) < 4 {
			return
		}
		addVariants(s)
		trimmed := strings.TrimSpace(s)
		if trimmed != s {
			addVariants(trimmed)
		}
	}

	var inspectJSONValue func(key string, val any, forceSecret bool, depth int)
	inspectJSONValue = func(key string, val any, forceSecret bool, depth int) {
		if depth > 6 {
			return
		}
		switch v := val.(type) {
		case map[string]any:
			nestedForce := forceSecret || key == "credential_source" || key == "headers" || key == "format"
			for k, child := range v {
				inspectJSONValue(strings.ToLower(strings.TrimSpace(k)), child, nestedForce, depth+1)
			}
		case []any:
			for _, item := range v {
				inspectJSONValue(key, item, forceSecret, depth+1)
			}
		case string:
			if len(v) < 4 {
				return
			}
			switch key {
			case "type":
				if v != "service_account" && v != "authorized_user" && v != "external_account" {
					addLiteral(v)
				}
			case "token_uri":
				if v != "https://oauth2.googleapis.com/token" {
					addLiteral(v)
				}
			case "private_key", "private_key_id", "client_email", "client_id",
				"client_secret", "refresh_token", "access_token", "id_token",
				"audience", "subject_token_type", "service_account_impersonation_url",
				"token":
				addLiteral(v)
			default:
				if forceSecret {
					addLiteral(v)
				}
			}
		}
	}

	inspectMaybeJSON := func(raw string, allowDiskRead bool) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		if strings.HasPrefix(trimmed, "{") {
			var doc map[string]any
			if err := json.Unmarshal([]byte(trimmed), &doc); err == nil {
				inspectJSONValue("", doc, false, 0)
			}
			return
		}
		if allowDiskRead && !strings.ContainsAny(trimmed, "\"\n\r") {
			if info, err := os.Stat(trimmed); err == nil && !info.IsDir() && info.Size() > 0 && info.Size() <= 256*1024 {
				if data, readErr := os.ReadFile(trimmed); readErr == nil {
					var doc map[string]any
					if err := json.Unmarshal(data, &doc); err == nil {
						inspectJSONValue("", doc, false, 0)
					}
				}
			}
		}
	}

	if creds.File != "" {
		addLiteral(creds.File)
		inspectMaybeJSON(creds.File, true)
	}
	if len(creds.JSON) > 0 {
		jsonStr := string(creds.JSON)
		addLiteral(jsonStr)
		inspectMaybeJSON(jsonStr, false)
	}
	if creds.ImpersonateServiceAccount != "" {
		addLiteral(creds.ImpersonateServiceAccount)
	}
	if creds.QuotaProject != "" {
		addLiteral(creds.QuotaProject)
	}
	for _, del := range creds.ImpersonateDelegates {
		if del != "" {
			addLiteral(del)
		}
	}
	for _, extra := range extraSecrets {
		if extra == "" {
			continue
		}
		addLiteral(extra)
		inspectMaybeJSON(extra, strings.HasSuffix(strings.ToLower(strings.TrimSpace(extra)), ".json"))
	}

	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return out
}

func collectEndpointURLSecrets(ep bigqueryexporter.EndpointConfig) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string, minLen int) {
		if s == "" || len(s) < minLen {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, raw := range []string{ep.URL, ep.AdminURL} {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		// Always preserve the full URL string alongside non-trivial components.
		add(trimmed, 1)
		u, err := url.Parse(trimmed)
		if err != nil {
			continue
		}
		if u.User != nil {
			add(u.User.String(), 4)
			add(u.User.Username(), 4)
			if pass, hasPass := u.User.Password(); hasPass {
				add(pass, 4)
			}
		}
		if u.RawQuery != "" {
			if q, qErr := url.ParseQuery(u.RawQuery); qErr == nil {
				qKeys := make([]string, 0, len(q))
				for k := range q {
					qKeys = append(qKeys, k)
				}
				slices.Sort(qKeys)
				for _, k := range qKeys {
					for _, val := range q[k] {
						add(val, 4)
					}
				}
			}
			for _, part := range strings.Split(u.RawQuery, "&") {
				if eq := strings.IndexByte(part, '='); eq >= 0 {
					add(part[eq+1:], 4)
				}
			}
		}
	}
	return out
}

func nextQuoteEscapeOrNewline(s string, stopOnNewline bool) int {
	limit := min(len(s), 64)
	for i := 0; i < limit; i++ {
		b := s[i]
		if b == '"' || b == '\\' || (stopOnNewline && b == '\n') {
			return i
		}
	}
	for off := limit; off < len(s); {
		end := min(len(s), off+4096)
		chunk := s[off:end]
		best := len(chunk)
		if bs := strings.IndexByte(chunk, '\\'); bs >= 0 {
			best = bs
		}
		if q := strings.IndexByte(chunk[:best], '"'); q >= 0 {
			best = q
		}
		if stopOnNewline {
			if nl := strings.IndexByte(chunk[:best], '\n'); nl >= 0 {
				best = nl
			}
		}
		if best < len(chunk) {
			return off + best
		}
		off = end
	}
	return -1
}

func findClosingJSONEscapedQuote(s string) int {
	for i := 0; i < len(s); {
		if s[i] == '"' || s[i] == '\n' {
			return -1
		}
		if s[i] != '\\' {
			if len(s)-i >= 16 {
				step := nextQuoteEscapeOrNewline(s[i:], true)
				if step < 0 {
					return -1
				}
				i += step
				continue
			}
			i++
			continue
		}
		if strings.HasPrefix(s[i:], `\\\\`) {
			i += 4
			continue
		}
		if strings.HasPrefix(s[i:], `\\\"`) {
			i += 4
			continue
		}
		if strings.HasPrefix(s[i:], `\"`) {
			return i
		}
		if i+1 < len(s) {
			i += 2
			continue
		}
		return -1
	}
	return -1
}

func scanUnescapedQuoteOrEOL(s string) int {
	escaped := false
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == '\n' {
			return i
		}
		if escaped {
			escaped = false
			i++
			continue
		}
		if ch != '\\' && ch != '"' && len(s)-i >= 16 {
			step := nextQuoteEscapeOrNewline(s[i:], true)
			if step < 0 {
				return len(s)
			}
			i += step
			continue
		}
		if ch == '\\' {
			escaped = true
			i++
			continue
		}
		if ch == '"' {
			return i
		}
		i++
	}
	return len(s)
}

var (
	reCredProseMutuallyExclusive = regexp.MustCompile(`^(?:(?:and|or)\s+credentials\.(?:file|json|impersonate_service_account)|credentials\.(?:file|json|impersonate_service_account)\s+(?:and|or)\s+credentials\.(?:file|json|impersonate_service_account))\s+(?:are|is)\s+mutually\s+exclusive$`)
	reCredProseVerbPredicate     = regexp.MustCompile(`^(?:(?:must(?:\s+not)?|cannot|should(?:\s+not)?|may\s+not)\s+(?:be\s+(?:non-empty|empty|blank|set|specified|configured|provided|valid(?:\s+(?:json|yaml))?|a\s+(?:string|object|map|file)|mutually\s+exclusive)|specify\s+(?:credentials?|a\s+(?:file|path|value))|contain\s+(?:valid\s+)?(?:json|yaml|credentials?))|(?:(?:is|are)(?:\s+not)?\s+(?:empty|non-empty|blank|required|missing|invalid|valid|set|specified|configured|provided|readable|unreadable|mutually\s+exclusive|a\s+(?:directory|file|regular\s+file|string))|has\s+(?:no\s+(?:value|credentials?)|(?:invalid|unsupported)\s+(?:type|format|value|json|yaml))))$`)
	reCredProseInvalid           = regexp.MustCompile(`^invalid\s+(?:json|yaml|pem(?:/json)?|credentials?|config(?:uration)?|type|format|syntax|encoding|content|input|value|parameter|option|field|character|header|utf-?8)(?:\s+(?:format|type|syntax|data|value|encoding|string))?$`)
	reCredProseInvalidDetail     = regexp.MustCompile(`^unexpected\s+(?:end\s+of\s+json\s+input|eof|character(?:\s+(?:'[^'\\]'|'\\[^']{1,5}'))?(?:\s+looking\s+for\s+beginning\s+of\s+(?:value|object\s+key\s+string|string|array))?|token(?:\s+(?:true|false|null|nan|infinity|eof|string|number|object|array|boolean|[^a-z0-9_\s'"\\]{1,2}|'(?:true|false|null|[^'\\]|\\[^']{1,5})'))?)$`)
	reCredProseUnsupported       = regexp.MustCompile(`^(?:unsupported|unknown)(?:\s+credentials?)?\s+(?:type|format|config(?:uration)?|mode|encoding|source)$`)
	reCredProseFailedOrUnable    = regexp.MustCompile(`^(?:failed(?:\s+(?:unexpectedly|to\s+(?:read|open|parse|load|decode|unmarshal|validate|stat|find|locate|access|resolve)(?:\s+(?:the\s+)?(?:file|credentials|json|yaml|config|data))?))?|unable\s+to\s+(?:read|open|parse|load|decode|unmarshal|validate|stat|find|locate|access|resolve)(?:\s+(?:the\s+)?(?:file|credentials|json|yaml|config|data))?)$`)
	reCredProseMissing           = regexp.MustCompile(`^missing(?:/corrupt|\s+(?:or\s+(?:corrupt|invalid|empty)|required\s+(?:credentials?|field|value|parameter|config(?:uration)?)|credentials?|value|field|config(?:uration)?))$`)
	reCredProseCouldNotFind      = regexp.MustCompile(`^could\s+not\s+(?:find|read|open|load|parse)\s+(?:default\s+)?credentials?$`)
	reCredProseActionPrefix      = regexp.MustCompile(`^(?:(?:cannot|unable\s+to|could\s+not|failed(?:\s+to)?|error)\s+(?:open|read|parse|load|decode|stat|find|locate|access|resolve)(?:ing)?|loading|reading|parsing|opening)$`)
)

func hasWindowsDrivePrefixAnywhere(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if i > 0 && isASCIIWordByte(s[i-1]) {
			continue
		}
		b := s[i]
		if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) &&
			s[i+1] == ':' &&
			!isHorizontalOrVerticalSpace(s[i+2]) && s[i+2] != '\r' && s[i+2] != '\n' {
			return true
		}
	}
	return false
}

func isCredentialsProseLabelToken(tok string) bool {
	switch strings.ToLower(tok) {
	case "error", "warn", "warning", "note", "reason", "hint", "status", "details", "detail", "info", "message":
		return true
	default:
		return false
	}
}

func isCredentialsProseLabelChain(lhs string) bool {
	parts := strings.Split(lhs, ":")
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" || !isCredentialsProseLabelToken(trimmed) {
			return false
		}
	}
	return true
}

func isCredentialsProsePhrase(norm string) bool {
	switch norm {
	case "permission denied",
		"access denied",
		"no such file",
		"no such file or directory",
		"not found",
		"file not found",
		"does not exist",
		"already exists",
		"is a directory",
		"not a directory",
		"not a file",
		"not a regular file",
		"empty",
		"required",
		"unreadable",
		"non-empty",
		"non-empty string required",
		"open/read",
		"open/read failure",
		"open/read error",
		"pem/json":
		return true
	}
	return reCredProseMutuallyExclusive.MatchString(norm) ||
		reCredProseVerbPredicate.MatchString(norm) ||
		reCredProseInvalid.MatchString(norm) ||
		reCredProseUnsupported.MatchString(norm) ||
		reCredProseFailedOrUnable.MatchString(norm) ||
		reCredProseMissing.MatchString(norm) ||
		reCredProseCouldNotFind.MatchString(norm)
}

func isValidJSONUnmarshalKind(kind string) bool {
	switch kind {
	case "string", "number", "bool", "boolean", "array", "object", "null",
		"float", "int", "int64", "uint", "uint64", "map", "slice", "struct":
		return true
	default:
		return false
	}
}

func isDisallowedGoFieldExtension(seg string) bool {
	switch strings.ToLower(seg) {
	case "json", "yaml", "yml", "pem", "key", "p8", "p12", "pfx", "jks",
		"pub", "crt", "cer", "der", "txt", "env", "conf", "cfg", "toml",
		"ini", "bak", "tmp", "log", "xml", "csv", "tsv", "bin",
		"dat", "secret", "cred", "creds":
		return true
	default:
		return false
	}
}

func isSafeSchemaStructRoot(seg string) bool {
	switch strings.ToLower(seg) {
	case "config", "credentialsconfig", "authconfig",
		"exporter", "exporterconfig", "bigqueryconfig",
		"serviceaccountkey", "externalaccountconfig",
		"batchconfig", "queueconfig", "queuebatchconfig", "retryconfig",
		"timeoutconfig", "tableconfig", "storageconfig", "tlsconfig",
		"clientconfig", "endpointconfig", "writeconfig", "logsconfig",
		"signalconfig", "searchindexconfig", "autocreateconfig",
		"backpressureconfig", "keepaliveconfig", "limitsconfig",
		"quarantineconfig", "offloadconfig", "redactionconfig":
		return true
	default:
		return false
	}
}

func isSafeGoStructFieldPath(fieldPath string) bool {
	if fieldPath == "" {
		return false
	}
	segs := strings.Split(fieldPath, ".")
	if len(segs) < 2 || len(segs) > 6 {
		return false
	}
	for i, seg := range segs {
		if seg == "" || len(seg) > 64 {
			return false
		}
		first := seg[0]
		isLetter := (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z')
		if !isLetter {
			return false
		}
		for j := 1; j < len(seg); j++ {
			if !isASCIIWordByte(seg[j]) {
				return false
			}
		}
		if i == 0 {
			if !isSafeSchemaStructRoot(seg) {
				return false
			}
		} else if isDisallowedGoFieldExtension(seg) {
			return false
		}
	}
	return true
}

func isSafeGoType(t string) bool {
	for range 4 {
		t = strings.TrimPrefix(t, "*")
		switch {
		case strings.HasPrefix(t, "[]"):
			t = t[2:]
		case strings.HasPrefix(t, "map[string]"):
			t = t[len("map[string]"):]
		case strings.HasPrefix(t, "map[int]"):
			t = t[len("map[int]"):]
		default:
			switch strings.ToLower(t) {
			case "string", "bool", "byte", "rune", "any", "interface{}", "interface {}",
				"int", "int8", "int16", "int32", "int64",
				"uint", "uint8", "uint16", "uint32", "uint64",
				"float32", "float64", "time.duration", "time.time":
				return true
			default:
				return false
			}
		}
	}
	return false
}

func isSafeGoUnmarshalDetail(orig string) bool {
	// Require pure ASCII so strings.ToLower preserves exact byte offsets across slices.
	for i := range len(orig) {
		if orig[i] >= 0x80 {
			return false
		}
	}
	low := strings.ToLower(orig)
	const prefix = "cannot unmarshal "
	if !strings.HasPrefix(low, prefix) {
		return false
	}
	origTail := orig[len(prefix):]
	lowTail := low[len(prefix):]
	sp := strings.IndexByte(lowTail, ' ')
	if sp < 0 {
		return isValidJSONUnmarshalKind(lowTail)
	}
	if !isValidJSONUnmarshalKind(lowTail[:sp]) {
		return false
	}
	restOrig := origTail[sp:]
	restLow := lowTail[sp:]
	const goValuePrefix = " into go value of type "
	if strings.HasPrefix(restLow, goValuePrefix) {
		return isSafeGoType(restOrig[len(goValuePrefix):])
	}
	const goStructPrefix = " into go struct field "
	if strings.HasPrefix(restLow, goStructPrefix) {
		fieldAndType := restOrig[len(goStructPrefix):]
		typeIdx := strings.Index(strings.ToLower(fieldAndType), " of type ")
		if typeIdx <= 0 {
			return false
		}
		fieldPath := fieldAndType[:typeIdx]
		goType := fieldAndType[typeIdx+len(" of type "):]
		return isSafeGoStructFieldPath(fieldPath) && isSafeGoType(goType)
	}
	return false
}

func isCredentialsProseNoLabel(origNorm, norm string) bool {
	if strings.ContainsAny(norm, `"\`) || hasWindowsDrivePrefixAnywhere(norm) {
		return false
	}
	if colon := strings.IndexByte(norm, ':'); colon >= 0 {
		lhs := strings.TrimSpace(norm[:colon])
		rest := strings.TrimSpace(norm[colon+1:])
		if (lhs != "invalid json" && lhs != "invalid yaml") || rest == "" || strings.ContainsAny(rest, `:/\"`) {
			return false
		}
		origRest := ""
		if origColon := strings.IndexByte(origNorm, ':'); origColon >= 0 {
			origRest = strings.TrimSpace(origNorm[origColon+1:])
		}
		if isSafeGoUnmarshalDetail(origRest) {
			return true
		}
		if strings.ContainsAny(rest, `._`) {
			return false
		}
		return reCredProseInvalidDetail.MatchString(rest)
	}
	return isCredentialsProsePhrase(norm)
}

func isCredentialsProseOperand(op string) bool {
	origNorm := strings.Join(strings.Fields(strings.TrimRight(op, ".;!")), " ")
	if origNorm == "" {
		return false
	}
	norm := strings.ToLower(origNorm)
	if colon := strings.IndexByte(norm, ':'); colon >= 0 {
		label := strings.TrimSpace(norm[:colon])
		rest := strings.TrimSpace(norm[colon+1:])
		origRest := ""
		if origColon := strings.IndexByte(origNorm, ':'); origColon >= 0 {
			origRest = strings.TrimSpace(origNorm[origColon+1:])
		}
		if isCredentialsProseLabelToken(label) && rest != "" && isCredentialsProseNoLabel(origRest, rest) {
			return true
		}
	}
	return isCredentialsProseNoLabel(origNorm, norm)
}

func isRecognizedErrnoSuffix(errnoSuffix string) bool {
	if errnoSuffix == "" || strings.IndexByte(errnoSuffix, ':') >= 0 {
		return false
	}
	if (errnoSuffix[0] < 'a' || errnoSuffix[0] > 'z') && (errnoSuffix[0] < 'A' || errnoSuffix[0] > 'Z') {
		return false
	}
	orig := strings.Join(strings.Fields(strings.TrimRight(errnoSuffix, ".;!")), " ")
	low := strings.ToLower(orig)
	switch low {
	case "permission denied",
		"access denied",
		"access is denied",
		"no such file",
		"no such file or directory",
		"operation not permitted",
		"the system cannot find the file specified",
		"the system cannot find the path specified",
		"the system cannot find the drive specified",
		"the filename, directory name, or volume label syntax is incorrect",
		"is a directory",
		"not a directory",
		"not found",
		"file exists",
		"already exists",
		"bad file descriptor",
		"invalid argument",
		"input/output error",
		"i/o error",
		"i/o timeout",
		"interrupted system call",
		"too many open files",
		"too many levels of symbolic links",
		"file name too long",
		"read-only file system",
		"resource temporarily unavailable",
		"broken pipe",
		"connection reset by peer",
		"connection refused",
		"connection timed out",
		"connection aborted",
		"network is unreachable",
		"no route to host",
		"host is down",
		"software caused connection abort",
		"an existing connection was forcibly closed by the remote host",
		"no connection could be made because the target machine actively refused it",
		"device or resource busy",
		"no space left on device",
		"eof",
		"unexpected eof",
		"unexpected end of json input",
		"invalid json",
		"invalid yaml",
		"invalid syntax",
		"invalid format",
		"invalid configuration":
		return true
	default:
		if strings.ContainsAny(errnoSuffix, `{}"\/:`) || hasWindowsDrivePrefixAnywhere(errnoSuffix) {
			return false
		}
		if isSafeGoUnmarshalDetail(orig) {
			return true
		}
		if strings.ContainsAny(orig, `._`) {
			return false
		}
		return reCredProseInvalidDetail.MatchString(low)
	}
}

func shouldStripTrailingErrnoSuffix(lhs, errnoSuffix string) bool {
	if !isRecognizedErrnoSuffix(errnoSuffix) {
		return false
	}
	lhsNorm := strings.Join(strings.Fields(strings.ToLower(strings.TrimRight(lhs, ".;!"))), " ")
	if lhsNorm != "" && (isCredentialsProseLabelChain(lhsNorm) || reCredProseActionPrefix.MatchString(lhsNorm) || isCredentialsProseOperand(lhsNorm)) {
		return false
	}
	return true
}

func startsWithInnerPathOp(s string) bool {
	for _, innerOp := range []string{"open", "lstat", "stat", "CreateFile"} {
		if strings.HasPrefix(s, innerOp) && len(s) > len(innerOp)+1 && isHorizontalOrVerticalSpace(s[len(innerOp)]) {
			return true
		}
	}
	return false
}

func looksLikePathOrQuoteOperand(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '"' || s[0] == '\'' || strings.HasPrefix(s, `\"`) {
		return true
	}
	if strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, `\`) ||
		strings.HasPrefix(s, "~/") ||
		strings.HasPrefix(s, `~\`) ||
		strings.HasPrefix(s, "./") ||
		strings.HasPrefix(s, `.\`) ||
		strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, `..\`) {
		return true
	}
	if len(s) >= 3 &&
		((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) &&
		s[1] == ':' &&
		!isHorizontalOrVerticalSpace(s[2]) && s[2] != '\r' && s[2] != '\n' {
		return true
	}
	if startsWithInnerPathOp(s) {
		return false
	}
	op := strings.TrimSpace(s[:scanUnescapedQuoteOrEOL(s)])
	if op == "" {
		return false
	}
	return !isCredentialsProseOperand(op)
}

type lineJSONStringSpan struct {
	start int
	end   int
}

type lineJSONObjectContext struct {
	line             string
	objStart         int
	strSpans         []lineJSONStringSpan
	lastInnerStart   int
	lastInnerCtx     *lineJSONObjectContext
	lastInnerOffsets []int
}

func buildLineJSONObjectContext(line string) *lineJSONObjectContext {
	trimmedRight := strings.TrimRight(line, " \t\r")
	if !strings.HasSuffix(trimmedRight, "}") {
		return nil
	}
	objStart := -1
	attempts := 0
	for i := 0; i < len(trimmedRight) && attempts < 4; i++ {
		if trimmedRight[i] != '{' {
			continue
		}
		if i > 0 {
			prev := trimmedRight[i-1]
			if prev != ' ' && prev != '\t' && prev != ':' {
				continue
			}
		}
		attempts++
		if json.Valid([]byte(trimmedRight[i:])) {
			objStart = i
			break
		}
	}
	if objStart < 0 {
		return nil
	}
	var strSpans []lineJSONStringSpan
	inStr := false
	esc := false
	strStart := -1
	for j := objStart; j < len(trimmedRight); j++ {
		c := trimmedRight[j]
		if inStr {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				strSpans = append(strSpans, lineJSONStringSpan{start: strStart, end: j})
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			strStart = j
		}
	}
	return &lineJSONObjectContext{
		line:           trimmedRight,
		objStart:       objStart,
		strSpans:       strSpans,
		lastInnerStart: -1,
	}
}

func (c *lineJSONObjectContext) containingString(opStart, pathStart int) (lineJSONStringSpan, bool) {
	if c == nil || opStart < c.objStart || len(c.strSpans) == 0 {
		return lineJSONStringSpan{}, false
	}
	idx, found := slices.BinarySearchFunc(c.strSpans, opStart, func(sp lineJSONStringSpan, target int) int {
		if sp.end < target {
			return -1
		}
		if sp.start >= target {
			return 1
		}
		return 0
	})
	if !found {
		return lineJSONStringSpan{}, false
	}
	sp := c.strSpans[idx]
	if sp.start < opStart && pathStart <= sp.end {
		return sp, true
	}
	return lineJSONStringSpan{}, false
}

func parseASCII4Hex(s string) (rune, bool) {
	if len(s) < 4 {
		return 0, false
	}
	var val rune
	for i := range 4 {
		c := s[i]
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			val |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			val |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return val, true
}

func buildJSONStringRawToDecodedOffsets(quoted string, expectedDecodedLen int) []int {
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return nil
	}
	offsets := make([]int, len(quoted))
	for i := range offsets {
		offsets[i] = -1
	}
	decPos := 0
	end := len(quoted) - 1
	for i := 1; i < end; {
		offsets[i] = decPos
		b := quoted[i]
		if b != '\\' {
			if b < utf8.RuneSelf {
				decPos++
				i++
				continue
			}
			r, width := utf8.DecodeRuneInString(quoted[i:end])
			decPos += utf8.RuneLen(r)
			i += width
			continue
		}
		if i+1 >= end {
			return nil
		}
		switch quoted[i+1] {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			decPos++
			i += 2
		case 'u':
			if i+6 > end {
				return nil
			}
			r1, ok1 := parseASCII4Hex(quoted[i+2 : i+6])
			if !ok1 {
				return nil
			}
			if utf16.IsSurrogate(r1) && r1 <= 0xDBFF && i+12 <= end && quoted[i+6] == '\\' && quoted[i+7] == 'u' {
				if r2, ok2 := parseASCII4Hex(quoted[i+8 : i+12]); ok2 && r2 >= 0xDC00 && r2 <= 0xDFFF {
					decPos += utf8.RuneLen(utf16.DecodeRune(r1, r2))
					i += 12
					continue
				}
			}
			if utf16.IsSurrogate(r1) {
				decPos += utf8.RuneLen(utf8.RuneError)
			} else {
				decPos += utf8.RuneLen(r1)
			}
			i += 6
		default:
			return nil
		}
	}
	if decPos != expectedDecodedLen {
		return nil
	}
	offsets[end] = decPos
	return offsets
}

func (c *lineJSONObjectContext) innerContext(sp lineJSONStringSpan) (*lineJSONObjectContext, []int) {
	if c == nil || sp.start < 0 || sp.end+1 > len(c.line) {
		return nil, nil
	}
	if c.lastInnerStart == sp.start {
		return c.lastInnerCtx, c.lastInnerOffsets
	}
	c.lastInnerStart = sp.start
	quoted := c.line[sp.start : sp.end+1]
	var decoded string
	if err := json.Unmarshal([]byte(quoted), &decoded); err != nil {
		c.lastInnerCtx = nil
		c.lastInnerOffsets = nil
		return nil, nil
	}
	c.lastInnerCtx = buildLineJSONObjectContext(decoded)
	if c.lastInnerCtx != nil {
		c.lastInnerOffsets = buildJSONStringRawToDecodedOffsets(quoted, len(decoded))
	} else {
		c.lastInnerOffsets = nil
	}
	return c.lastInnerCtx, c.lastInnerOffsets
}

func decodeJSONStringPrefixOffset(quotedPrefix string) (int, bool) {
	var decoded string
	if err := json.Unmarshal([]byte(quotedPrefix+`"`), &decoded); err != nil {
		return 0, false
	}
	return len(decoded), true
}

func resolveInnerJSONStringOffset(c *lineJSONObjectContext, sp lineJSONStringSpan, offsets []int, absPos int) (int, bool) {
	rel := absPos - sp.start
	if offsets != nil {
		if rel < 1 || rel >= len(offsets) || offsets[rel] < 0 {
			return 0, false
		}
		return offsets[rel], true
	}
	return decodeJSONStringPrefixOffset(c.line[sp.start:absPos])
}

type lineLogfmtContext struct {
	line            string
	strSpans        []lineJSONStringSpan
	safeStatusSpans []lineJSONStringSpan
}

func isLogfmtKeyByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
		b == '_' || b == '.' || b == '-'
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func scanLogfmtKeyEnd(s string, pos, limit int) (kEnd int, incomplete bool) {
	kEnd = pos
	for kEnd < limit && isLogfmtKeyByte(s[kEnd]) {
		kEnd++
	}
	if kEnd == pos {
		return pos, false
	}
	if kEnd == limit {
		return kEnd, true
	}
	if s[kEnd] == '[' {
		dStart := kEnd + 1
		dEnd := dStart
		for dEnd < limit && s[dEnd] >= '0' && s[dEnd] <= '9' {
			dEnd++
		}
		if dEnd == limit {
			return dEnd, true
		}
		if dEnd > dStart && s[dEnd] == ']' {
			kEnd = dEnd + 1
			if kEnd == limit {
				return kEnd, true
			}
		}
	}
	return kEnd, false
}

func isSafeLogfmtKeyName(key string) bool {
	low := strings.ToLower(key)
	return !strings.Contains(low, "cred") &&
		!strings.Contains(low, "secret") &&
		!strings.Contains(low, "token") &&
		!strings.Contains(low, "key") &&
		!strings.Contains(low, "path") &&
		!strings.Contains(low, "file")
}

func isLogfmtFilenameStemChar(b byte) bool {
	return isASCIIWordByte(b) || b == '-' || b == ')' || b == ']' || b == '\'' || b == '+' || b == '~'
}

func isLogfmtFilenameStemBeforeDot(prefix string) bool {
	if prefix == "" {
		return false
	}
	last := prefix[len(prefix)-1]
	if last < utf8.RuneSelf {
		return isLogfmtFilenameStemChar(last)
	}
	r, _ := utf8.DecodeLastRuneInString(prefix)
	return r == utf8.RuneError ||
		unicode.IsLetter(r) ||
		unicode.IsNumber(r) ||
		unicode.IsMark(r) ||
		unicode.IsSymbol(r) ||
		unicode.Is(unicode.Pe, r) ||
		unicode.Is(unicode.Pf, r) ||
		unicode.Is(unicode.Pc, r) ||
		unicode.Is(unicode.Pd, r)
}

func isDisallowedDotfileCredExtension(seg string) bool {
	switch strings.ToLower(seg) {
	case "env", "pem", "key", "p8", "p12", "pfx", "jks",
		"pub", "crt", "cer", "der", "netrc", "pgpass",
		"secret", "cred", "creds":
		return true
	default:
		return false
	}
}

func hasDisallowedCredentialFileExt(val string) bool {
	for i := 0; i < len(val); i++ {
		if val[i] != '.' {
			continue
		}
		end := i + 1
		for end < len(val) && isASCIIWordByte(val[end]) {
			end++
		}
		if end == i+1 {
			continue
		}
		ext := val[i+1 : end]
		if isDisallowedDotfileCredExtension(ext) {
			return true
		}
		// Require a filename stem before generic config/doc extensions so prose like
		// "expected a .json file" does not match while ASCII and Unicode stems do.
		if i > 0 && isLogfmtFilenameStemBeforeDot(val[:i]) && isDisallowedGoFieldExtension(ext) {
			return true
		}
	}
	return false
}

func isUnsafeLoggerSegmentName(seg string) bool {
	if !isSafeLogfmtKeyName(seg) {
		return true
	}
	low := strings.ToLower(seg)
	for _, needle := range []string{"pass", "auth", "oauth", "cert", "priv", "bearer", "cookie", "jwt"} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func isLoggerRotationOrCompressionSuffix(low string) bool {
	if low == "" {
		return false
	}
	switch low {
	case "gz", "gzip", "bz2", "bzip2", "xz", "zst", "zstd",
		"lz4", "lzma", "br", "zip", "tar", "tgz", "tbz2", "txz",
		"bak", "backup", "old", "orig", "tmp", "temp", "swp", "swo", "rot", "rotated", "part",
		"enc", "gpg", "asc", "age", "sig":
		return true
	}
	for _, pref := range []string{"bak", "backup", "old", "orig", "tmp", "temp", "rot", "rotated", "part"} {
		if !strings.HasPrefix(low, pref) || len(low) <= len(pref) {
			continue
		}
		rest := low[len(pref):]
		if (rest[0] == '_' || rest[0] == '-') && len(rest) > 1 {
			rest = rest[1:]
		}
		if isAllASCIIDigits(rest) {
			return true
		}
	}
	if len(low) >= 2 && low[0] == 'v' && isAllASCIIDigits(low[1:]) {
		return true
	}
	if low[0] < '0' || low[0] > '9' {
		return false
	}
	for i := 1; i < len(low); i++ {
		b := low[i]
		if b >= '0' && b <= '9' {
			continue
		}
		if (b == '-' || b == '_' || b == 't') && i+1 < len(low) {
			continue
		}
		if b == 'z' && i == len(low)-1 {
			continue
		}
		return false
	}
	return true
}

func isSafeLogfmtLoggerIdentifier(key, val string) bool {
	if !strings.EqualFold(key, "logger") || val == "" || !strings.ContainsRune(val, '.') {
		return false
	}
	segs := strings.Split(val, ".")
	if len(segs) < 2 || len(segs) > 12 {
		return false
	}
	for i, seg := range segs {
		if seg == "" || len(seg) > 64 {
			return false
		}
		for j := 0; j < len(seg); j++ {
			b := seg[j]
			if !isASCIIWordByte(b) && b != '-' {
				return false
			}
		}
		if isUnsafeLoggerSegmentName(seg) {
			return false
		}
		if i > 0 && (isDisallowedDotfileCredExtension(seg) ||
			(i < len(segs)-1 && !strings.EqualFold(seg, "log") && isDisallowedGoFieldExtension(seg))) {
			return false
		}
	}
	lastLow := strings.ToLower(segs[len(segs)-1])
	if isLoggerRotationOrCompressionSuffix(lastLow) {
		return false
	}
	if lastLow != "log" &&
		(isDisallowedGoFieldExtension(lastLow) || isDisallowedDotfileCredExtension(lastLow)) {
		return false
	}
	return true
}

func isSafeLogfmtCallerSourceLocation(key, val string) bool {
	if !strings.EqualFold(key, "caller") || val == "" || hasExplicitLogfmtPathPrefixOrDrive(val) || hasDisallowedCredentialFileExt(val) {
		return false
	}
	if strings.Contains(val, "..") || strings.Contains(val, "//") || strings.ContainsAny(val, `\"{}'`) {
		return false
	}
	colon := strings.LastIndexByte(val, ':')
	if colon <= 0 || colon == len(val)-1 {
		return false
	}
	filePart := val[:colon]
	linePart := val[colon+1:]
	for i := 0; i < len(linePart); i++ {
		if linePart[i] < '0' || linePart[i] > '9' {
			return false
		}
	}
	if !strings.HasSuffix(strings.ToLower(filePart), ".go") || len(filePart) <= 3 {
		return false
	}
	for i := 0; i < len(filePart); i++ {
		b := filePart[i]
		if !isASCIIWordByte(b) && b != '/' && b != '.' && b != '-' && b != '@' {
			return false
		}
	}
	return true
}

func hasExplicitLogfmtPathPrefixOrDrive(val string) bool {
	return strings.HasPrefix(val, "/") || strings.HasPrefix(val, `\`) ||
		strings.HasPrefix(val, "~/") || strings.HasPrefix(val, `~\`) ||
		strings.HasPrefix(val, "./") || strings.HasPrefix(val, `.\`) ||
		strings.HasPrefix(val, "../") || strings.HasPrefix(val, `..\`) ||
		hasWindowsDrivePrefixAnywhere(val)
}

func isSafeCredProseFieldValue(val string) bool {
	if isCredentialsProseOperand(val) {
		return true
	}
	norm := strings.Join(strings.Fields(strings.TrimSpace(val)), " ")
	low := strings.ToLower(norm)
	for _, prefix := range []string{"credentials:", "credentials file:", "credentials.file:", "reading credentials:", "parsing credentials:", "loading credentials:"} {
		if strings.HasPrefix(low, prefix) {
			rest := strings.TrimSpace(norm[len(prefix):])
			return rest != "" && isCredentialsProseOperand(rest)
		}
	}
	return false
}

func isPrimaryStatusLogfmtKey(key string) bool {
	switch strings.ToLower(key) {
	case "msg", "message", "error", "err":
		return true
	default:
		return false
	}
}

func isCredentialsStatusPredicateWord(low string) bool {
	switch low {
	case "failed", "fail", "fails", "failure", "unable", "cannot", "could",
		"missing", "expired", "expire", "expires", "invalid", "unavailable",
		"denied", "rejected", "unauthorized", "unauthenticated", "timeout",
		"timed", "error", "empty", "blank", "non-empty", "required",
		"corrupt", "corrupted", "unsupported", "unknown", "unreadable",
		"configured", "provided", "specified", "set", "present", "available",
		"disabled", "mutually", "exclusive", "not", "no", "none", "without":
		return true
	default:
		return false
	}
}

func isSafeCredentialsStatusWord(low string) bool {
	if isCredentialsStatusPredicateWord(low) {
		return true
	}
	switch low {
	case "to", "the", "a", "an", "for", "from", "of", "in", "on", "or", "and",
		"with", "while", "when", "by", "as", "is", "are", "was", "were", "be",
		"been", "has", "have", "had", "do", "does", "did", "may", "must",
		"should", "can", "will", "would", "application", "default", "credentials",
		"credential", "auth", "authentication", "authorization", "oauth",
		"refresh", "refreshed", "refreshing", "obtain", "obtained", "obtaining",
		"acquire", "acquired", "acquiring", "load", "loaded", "loading",
		"find", "found", "finding", "read", "reading", "open", "opening",
		"parse", "parsed", "parsing", "decode", "decoded", "decoding",
		"validate", "validated", "validating", "resolve", "resolved", "resolving",
		"detect", "detected", "detecting", "fetch", "fetched", "fetching",
		"check", "checking", "setup", "init", "initialize", "initializing",
		"permission", "access", "out", "warn", "warning", "status", "reason",
		"readable", "enabled", "context", "environment", "metadata", "server",
		"workload", "identity", "adc", "gcp", "iam", "oidc", "source", "type",
		"mode", "format", "config", "configuration", "option", "parameter",
		"field", "value", "file", "data", "json", "yaml", "pem", "google",
		"default-credentials":
		return true
	default:
		return false
	}
}

func hasPathOpWithRecognizedErrno(val string) bool {
	if !strings.Contains(val, ": ") {
		return false
	}
	opLocs := reDiagPathOpPrefix.FindAllStringIndex(val, -1)
	var nonCredLocs [][2]int
	for _, loc := range opLocs {
		if loc[1]-loc[0] >= len("credentials") && strings.Contains(strings.ToLower(val[loc[0]:loc[1]]), "credentials") {
			continue
		}
		nonCredLocs = append(nonCredLocs, [2]int{loc[0], loc[1]})
	}
	for idx, loc := range nonCredLocs {
		winEnd := len(val)
		if idx+1 < len(nonCredLocs) {
			winEnd = nonCredLocs[idx+1][0]
		}
		after := val[loc[1]:winEnd]
		firstRel := strings.Index(after, ": ")
		if firstRel < 0 {
			continue
		}
		firstLHSNorm := strings.Join(strings.Fields(strings.ToLower(strings.TrimRight(after[:firstRel], ".;!"))), " ")
		if firstLHSNorm != "" && reCredProseActionPrefix.MatchString(firstLHSNorm) {
			continue
		}
		for off := firstRel; off < len(after); {
			rel := strings.Index(after[off:], ": ")
			if rel < 0 {
				break
			}
			colonIdx := off + rel
			lhs := strings.TrimSpace(after[:colonIdx])
			rest := after[colonIdx+2:]
			nextRel := strings.Index(rest, ": ")
			var errnoCand string
			if nextRel < 0 {
				errnoCand = rest
			} else if nextRel > 0 {
				errnoCand = rest[:nextRel]
			}
			if errnoCand != "" && shouldStripTrailingErrnoSuffix(lhs, errnoCand) {
				return true
			}
			off = colonIdx + 2
		}
	}
	return false
}

func isSafePrimaryCredentialsStatusProse(val string) bool {
	if val == "" || hasDisallowedCredentialFileExt(val) || hasWindowsDrivePrefixAnywhere(val) || hasPathOpWithRecognizedErrno(val) {
		return false
	}
	if strings.ContainsAny(val, `/\?#&={}[]"()<>|*$@;~`+"`"+`_+'0123456789`) {
		return false
	}
	var wordBuf [64]byte
	wordCount := 0
	sawCredentials := false
	sawPredicate := false
	for i := 0; i < len(val); {
		for i < len(val) && isHorizontalOrVerticalSpace(val[i]) {
			i++
		}
		if i >= len(val) {
			break
		}
		start := i
		for i < len(val) && !isHorizontalOrVerticalSpace(val[i]) {
			i++
		}
		end := i
		if end > start && (val[end-1] == '.' || val[end-1] == '!' || val[end-1] == ',' || val[end-1] == ':') {
			end--
		}
		if end <= start || end-start > len(wordBuf) {
			return false
		}
		for k := start; k < end; k++ {
			b := val[k]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			} else if (b < 'a' || b > 'z') && b != '-' {
				return false
			}
			wordBuf[k-start] = b
		}
		lowWord := string(wordBuf[:end-start])
		if !isSafeCredentialsStatusWord(lowWord) {
			return false
		}
		if lowWord == "credentials" || lowWord == "default-credentials" {
			sawCredentials = true
		}
		if isCredentialsStatusPredicateWord(lowWord) {
			sawPredicate = true
		}
		wordCount++
	}
	return wordCount >= 2 && sawCredentials && sawPredicate
}

func isUnsafeLogfmtSiblingValue(key, val string) bool {
	if isSafeLogfmtCallerSourceLocation(key, val) || isSafeLogfmtLoggerIdentifier(key, val) {
		return false
	}
	if strings.EqualFold(key, "logger") && strings.ContainsRune(val, '.') {
		return true
	}
	if hasDisallowedCredentialFileExt(val) {
		return true
	}
	if strings.ContainsAny(val, `/\`) || hasWindowsDrivePrefixAnywhere(val) {
		return true
	}
	if !strings.Contains(strings.ToLower(val), "credentials") {
		return false
	}
	if isPrimaryStatusLogfmtKey(key) && isSafePrimaryCredentialsStatusProse(val) {
		return false
	}
	return !isPrimaryDiagErrorLogfmtKey(key) || !isSafeCredProseFieldValue(val)
}

func isTrailingLineCR(line string, idx int) bool {
	return idx == len(line)-1 && line[idx] == '\r'
}

func buildLineLogfmtContext(line string) *lineLogfmtContext {
	ctx, _ := buildLineLogfmtContextWithSiblingSpans(line)
	return ctx
}

func isFailClosedUnsafeLogfmtSibling(key, val string) bool {
	return strings.EqualFold(key, "caller") || strings.ContainsAny(val, "?#&=")
}

func isPrimaryDiagErrorLogfmtKey(key string) bool {
	switch strings.ToLower(key) {
	case "msg", "message", "error", "err", "op":
		return true
	default:
		return false
	}
}

func isRealLogfmtPathErrorTarget(key, val string, locs [][]int) (isTarget, safeCredProse bool) {
	if len(locs) == 0 {
		return false, false
	}
	if isPrimaryStatusLogfmtKey(key) && isSafePrimaryCredentialsStatusProse(val) {
		return false, true
	}
	sawOnlyCredProse := false
	for _, loc := range locs {
		op := val[loc[0]:loc[1]]
		after := val[loc[1]:]
		if strings.Contains(strings.ToLower(op), "credentials") {
			if startsWithInnerPathOp(after) {
				continue
			}
			if !looksLikePathOrQuoteOperand(after) {
				sawOnlyCredProse = true
				continue
			}
			if isPrimaryDiagErrorLogfmtKey(key) ||
				hasExplicitLogfmtPathPrefixOrDrive(after) ||
				(len(after) > 0 && (after[0] == '"' || after[0] == '\'' || strings.HasPrefix(after, `\"`))) {
				return true, false
			}
			return false, false
		}
		if hasExplicitLogfmtPathPrefixOrDrive(after) ||
			(len(after) > 0 && (after[0] == '"' || after[0] == '\'' || strings.HasPrefix(after, `\"`))) {
			return true, false
		}
		if colonIdx := strings.LastIndex(after, ": "); colonIdx > 0 {
			lhs := strings.TrimSpace(after[:colonIdx])
			if shouldStripTrailingErrnoSuffix(lhs, after[colonIdx+2:]) {
				return true, false
			}
		}
		if isPrimaryDiagErrorLogfmtKey(key) && !strings.ContainsAny(after, " \t") {
			return true, false
		}
		return false, false
	}
	if sawOnlyCredProse &&
		!hasDisallowedCredentialFileExt(val) &&
		!strings.ContainsAny(val, `/\`) &&
		!hasWindowsDrivePrefixAnywhere(val) {
		return false, true
	}
	return false, false
}

type logfmtCredEvalState struct {
	line                   string
	credContext            bool
	targetSpan             *lineJSONStringSpan
	framedSpans            []lineJSONStringSpan
	safeStatusSpans        []lineJSONStringSpan
	hardUnsafeSpans        []diagSpan
	framingOnlyUnsafeSpans []diagSpan
	failClosedCtx          bool
}

func isTrailingUnquotedBearerIntro(key, val string, atEOL bool) bool {
	if !atEOL || !strings.EqualFold(val, "bearer") {
		return false
	}
	low := stripHTTPHeaderLeafIndexSuffix(strings.ToLower(key))
	if leaf, hasHeader := stripHTTPHeaderKeyPrefix(low); hasHeader {
		low = leaf
	} else if dot := strings.LastIndexByte(low, '.'); dot >= 0 && dot+1 < len(low) {
		low = low[dot+1:]
	}
	switch low {
	case "auth", "authorization", "proxy-authorization", "proxy_authorization":
		return true
	}
	return strings.HasSuffix(low, "_authorization") || strings.HasSuffix(low, "-authorization")
}

func hasOnlyHorizontalSpaceToEOL(line string, idx int) bool {
	for i := idx; i < len(line); i++ {
		b := line[i]
		if b != ' ' && b != '\t' && !isTrailingLineCR(line, i) {
			return false
		}
	}
	return true
}

func isStructuredCommaUnquotedLogfmtKey(key string) bool {
	low := stripHTTPHeaderLeafIndexSuffix(strings.ToLower(key))
	if hdrLeaf, ok := stripHTTPHeaderKeyPrefix(low); ok {
		low = stripHTTPHeaderLeafIndexSuffix(hdrLeaf)
	} else if dot := strings.LastIndexByte(low, '.'); dot >= 0 && dot+1 < len(low) {
		low = low[dot+1:]
	}
	switch low {
	case "cookie", "cookie2", "set-cookie", "set_cookie", "set-cookie2", "set_cookie2",
		"authorization", "proxy-authorization", "proxy_authorization":
		return true
	}
	return strings.HasSuffix(low, "_cookie") || strings.HasSuffix(low, "-cookie") ||
		strings.HasSuffix(low, "_authorization") || strings.HasSuffix(low, "-authorization")
}

func scanLogfmtUnquotedFieldEnd(line, key string, valStart int, credContext bool) (vEnd, nextIdx int, commaConsumed bool) {
	credKey := isExplicitStandaloneCredentialLogfmtKey(key) || (credContext && isCredentialBearingLogfmtKey(key))
	suppressInternalSplit := isStructuredCommaUnquotedLogfmtKey(key)
	seenEq := false
	lastComma := -1
	j := valStart
	for j < len(line) && line[j] != ' ' && line[j] != '\t' && !isTrailingLineCR(line, j) {
		switch line[j] {
		case '=':
			seenEq = true
		case ',':
			lastComma = j
			if !suppressInternalSplit && (!credKey || !seenEq) {
				kEnd, _ := scanLogfmtKeyEnd(line, j+1, len(line))
				if kEnd > j+1 && kEnd < len(line) && line[kEnd] == '=' {
					return j, j + 1, true
				}
			}
		}
		j++
	}
	if j > valStart && lastComma == j-1 {
		return j - 1, j, true
	}
	return j, j, false
}

func findBalancedLogfmtContainerEnd(line string, start int, failBudget *int) (int, bool) {
	if start >= len(line) || (line[start] != '{' && line[start] != '[') {
		return 0, false
	}
	if failBudget != nil && *failBudget <= 0 {
		return 0, false
	}
	const maxContainerLookahead = 4096
	limit := min(len(line), start+maxContainerLookahead)
	if failBudget != nil {
		limit = min(limit, start+*failBudget)
	}
	depth := 0
	inQuote := false
	for i := start; i < limit; {
		b := line[i]
		if b == '\n' || isTrailingLineCR(line, i) {
			break
		}
		if inQuote {
			if b == '\\' && i+1 < limit {
				i += 2
				continue
			}
			if b == '"' {
				inQuote = false
			}
			i++
			continue
		}
		switch b {
		case '"':
			inQuote = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
		i++
	}
	if failBudget != nil {
		*failBudget -= limit - start
	}
	return 0, false
}

func skipMalformedLogfmtToken(line string, start int) int {
	i := start
	for i < len(line) {
		b := line[i]
		if b == ' ' || b == '\t' || isTrailingLineCR(line, i) {
			break
		}
		if b == ',' && hasValidLogfmtKeyAfterComma(line, i) {
			break
		}
		i++
	}
	if i == start && start < len(line) {
		return start + 1
	}
	return i
}

func advancePastMalformedLogfmtToken(line string, start int) int {
	i := skipMalformedLogfmtToken(line, start)
	if i < len(line) && line[i] == ',' && hasValidLogfmtKeyAfterComma(line, i) {
		return i + 1
	}
	return i
}

func (s *logfmtCredEvalState) appendHardUnsafe(start, end int) {
	if end > start {
		s.hardUnsafeSpans = append(s.hardUnsafeSpans, diagSpan{start: start, end: end, kind: diagSpanCred, repl: "[REDACTED]"})
	}
}

func (s *logfmtCredEvalState) appendFramingUnsafe(start, end int) {
	if end > start {
		s.framingOnlyUnsafeSpans = append(s.framingOnlyUnsafeSpans, diagSpan{start: start, end: end, kind: diagSpanCred, repl: "[REDACTED]"})
	}
}

func hasValidLogfmtKeyAfterComma(line string, commaIdx int) bool {
	restStart := commaIdx + 1
	for restStart < len(line) && (line[restStart] == ' ' || line[restStart] == '\t') {
		restStart++
	}
	if restStart >= len(line) || isTrailingLineCR(line, restStart) {
		return true
	}
	k2, _ := scanLogfmtKeyEnd(line, restStart, len(line))
	return k2 > restStart && k2 < len(line) && line[k2] == '='
}

func (s *logfmtCredEvalState) evalHardUnsafeSlice(key string, start, end int) {
	if end <= start {
		return
	}
	val := s.line[start:end]
	if !s.credContext {
		if isExplicitStandaloneCredentialLogfmtKey(key) {
			s.appendHardUnsafe(start, end)
		}
		return
	}
	safeCaller := strings.EqualFold(key, "caller") && isSafeLogfmtCallerSourceLocation(key, val)
	unsafeCaller := strings.EqualFold(key, "caller") && !safeCaller
	hasRawPathPrefix := hasExplicitLogfmtPathPrefixOrDrive(val) && !strings.HasPrefix(val, `\"`)
	if unsafeCaller || hasRawPathPrefix || isCredentialBearingLogfmtKey(key) {
		s.appendHardUnsafe(start, end)
		return
	}
	if opLoc := reDiagPathOpPrefix.FindStringIndex(val); opLoc != nil {
		prefix := strings.ReplaceAll(val[:opLoc[0]], `\"`, "")
		prefixUnsafe := strings.ContainsAny(prefix, `/\`) || hasDisallowedCredentialFileExt(strings.TrimRight(prefix, ": \t"))
		if !prefixUnsafe {
			return
		}
	}
	if isUnsafeLogfmtSiblingValue(key, val) {
		s.appendHardUnsafe(start, end)
	}
}

func (s *logfmtCredEvalState) evalQuotedField(key string, valStart, closeQ int) {
	val := s.line[valStart+1 : closeQ]
	if !s.credContext {
		if isExplicitStandaloneCredentialLogfmtKey(key) {
			s.appendHardUnsafe(valStart+1, closeQ)
		}
		return
	}
	safeCaller := strings.EqualFold(key, "caller") && isSafeLogfmtCallerSourceLocation(key, val)
	unsafeCaller := strings.EqualFold(key, "caller") && !safeCaller
	failClosed := isFailClosedUnsafeLogfmtSibling(key, val) && !safeCaller
	if unsafeCaller || hasExplicitLogfmtPathPrefixOrDrive(val) || isCredentialBearingLogfmtKey(key) {
		s.appendHardUnsafe(valStart+1, closeQ)
		return
	}
	isSafePrimaryStatus := isPrimaryStatusLogfmtKey(key) && isSafePrimaryCredentialsStatusProse(val)
	opLocs := reDiagPathOpPrefix.FindAllStringIndex(val, -1)
	switch {
	case len(opLocs) > 0:
		prefix := val[:opLocs[0][0]]
		prefixUnsafe := strings.ContainsAny(prefix, `/\`) || hasDisallowedCredentialFileExt(strings.TrimRight(prefix, ": \t"))
		isTarget, safeCredProse := isRealLogfmtPathErrorTarget(key, val, opLocs)
		switch {
		case failClosed:
			if prefixUnsafe || !isTarget || isUnsafeLogfmtSiblingValue(key, val) {
				s.appendHardUnsafe(valStart+1, closeQ)
			} else {
				s.appendFramingUnsafe(valStart+1, closeQ)
			}
		case isSafePrimaryStatus:
			sp := lineJSONStringSpan{start: valStart, end: closeQ}
			s.framedSpans = append(s.framedSpans, sp)
			s.safeStatusSpans = append(s.safeStatusSpans, sp)
		case safeCredProse && !prefixUnsafe:
			s.framedSpans = append(s.framedSpans, lineJSONStringSpan{start: valStart, end: closeQ})
		case !prefixUnsafe && isTarget && s.targetSpan == nil:
			sp := lineJSONStringSpan{start: valStart, end: closeQ}
			s.targetSpan = &sp
			s.framedSpans = append(s.framedSpans, sp)
		default:
			if prefixUnsafe || !isTarget {
				s.appendHardUnsafe(valStart+1, closeQ)
			} else {
				s.failClosedCtx = true
				s.appendHardUnsafe(s.targetSpan.start+1, s.targetSpan.end)
				s.appendHardUnsafe(valStart+1, closeQ)
			}
		}
	case isSafePrimaryStatus:
		s.safeStatusSpans = append(s.safeStatusSpans, lineJSONStringSpan{start: valStart, end: closeQ})
	case isUnsafeLogfmtSiblingValue(key, val):
		s.appendHardUnsafe(valStart+1, closeQ)
	case failClosed:
		s.appendFramingUnsafe(valStart+1, closeQ)
	}
}

func (s *logfmtCredEvalState) evalUnquotedField(key string, valStart, vEnd, nextIdx int) {
	val := s.line[valStart:vEnd]
	atEOL := hasOnlyHorizontalSpaceToEOL(s.line, nextIdx)
	if !s.credContext {
		if isExplicitStandaloneCredentialLogfmtKey(key) && !isTrailingUnquotedBearerIntro(key, val, atEOL) {
			s.appendHardUnsafe(valStart, vEnd)
		}
		return
	}
	safeCaller := strings.EqualFold(key, "caller") && isSafeLogfmtCallerSourceLocation(key, val)
	unsafeCaller := strings.EqualFold(key, "caller") && !safeCaller
	failClosed := isFailClosedUnsafeLogfmtSibling(key, val) && !safeCaller
	if unsafeCaller || isCredentialBearingLogfmtKey(key) || isUnsafeLogfmtSiblingValue(key, val) {
		if !isTrailingUnquotedBearerIntro(key, val, atEOL) {
			s.appendHardUnsafe(valStart, vEnd)
		}
	} else if failClosed {
		s.appendFramingUnsafe(valStart, vEnd)
	}
}

func buildLineLogfmtContextWithSiblingSpans(line string) (*lineLogfmtContext, []diagSpan) {
	return buildLineLogfmtContextAndCredentialSpans(line, true)
}

func collectStandaloneLogfmtCredentialSpans(line string, lineOffset int) []diagSpan {
	_, spans := buildLineLogfmtContextAndCredentialSpans(line, false)
	if len(spans) == 0 {
		return nil
	}
	if lineOffset == 0 {
		return spans
	}
	for i := range spans {
		spans[i].start += lineOffset
		spans[i].end += lineOffset
	}
	return spans
}

func buildLineLogfmtContextAndCredentialSpans(line string, credContext bool) (*lineLogfmtContext, []diagSpan) {
	if !strings.ContainsRune(line, '=') {
		return nil, nil
	}
	st := logfmtCredEvalState{
		line:        line,
		credContext: credContext,
	}
	invalidLogfmt := false
	afterField := false
	containerFailBudget := 4096
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if afterField && i < len(line) && line[i] == ',' {
			if !hasValidLogfmtKeyAfterComma(line, i) {
				invalidLogfmt = true
				i = advancePastMalformedLogfmtToken(line, i)
				afterField = false
				continue
			}
			i++
			afterField = false
			for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
				i++
			}
		}
		if i >= len(line) || isTrailingLineCR(line, i) {
			break
		}
		kEnd, _ := scanLogfmtKeyEnd(line, i, len(line))
		if kEnd <= i || kEnd >= len(line) || line[kEnd] != '=' {
			invalidLogfmt = true
			i = advancePastMalformedLogfmtToken(line, i)
			afterField = false
			continue
		}
		key := line[i:kEnd]
		valStart := kEnd + 1
		if valStart < len(line) && line[valStart] == '"' {
			rel := scanUnescapedQuoteOrEOL(line[valStart+1:])
			closeQ := valStart + 1 + rel
			if closeQ >= len(line) {
				st.evalHardUnsafeSlice(key, valStart+1, stripSingleTrailingCR(line, len(line)))
				invalidLogfmt = true
				break
			}
			if closeQ+1 < len(line) && line[closeQ+1] != ' ' && line[closeQ+1] != '\t' && !isTrailingLineCR(line, closeQ+1) {
				if line[closeQ+1] != ',' || !hasValidLogfmtKeyAfterComma(line, closeQ+1) {
					st.evalHardUnsafeSlice(key, valStart+1, closeQ)
					invalidLogfmt = true
					i = advancePastMalformedLogfmtToken(line, closeQ+1)
					afterField = false
					continue
				}
			} else if closeQ+1 < len(line) && (line[closeQ+1] == ' ' || line[closeQ+1] == '\t') {
				nextNS := closeQ + 1
				for nextNS < len(line) && (line[nextNS] == ' ' || line[nextNS] == '\t') {
					nextNS++
				}
				if nextNS < len(line) && line[nextNS] == ',' && !hasValidLogfmtKeyAfterComma(line, nextNS) {
					st.evalHardUnsafeSlice(key, valStart+1, closeQ)
					invalidLogfmt = true
					i = advancePastMalformedLogfmtToken(line, nextNS)
					afterField = false
					continue
				}
			}
			st.evalQuotedField(key, valStart, closeQ)
			i = closeQ + 1
			afterField = true
			continue
		}
		if valStart < len(line) && (line[valStart] == '{' || line[valStart] == '[') &&
			(isExplicitStandaloneCredentialLogfmtKey(key) || (credContext && isCredentialBearingLogfmtKey(key))) {
			if end, ok := findBalancedLogfmtContainerEnd(line, valStart, &containerFailBudget); ok {
				if (end >= len(line) || line[end] == ' ' || line[end] == '\t' || line[end] == ',' || isTrailingLineCR(line, end)) &&
					strings.ContainsAny(line[valStart:end], " \t,\"{}\\\r\n") {
					st.evalUnquotedField(key, valStart, end, end)
					invalidLogfmt = true
					i = end
					afterField = true
					continue
				}
				if strings.ContainsAny(line[valStart:end], " \t,\r\n") {
					if containerFailBudget > end-valStart {
						containerFailBudget -= end - valStart
					} else {
						containerFailBudget = 0
					}
				}
			}
		}
		vEnd, nextIdx, commaConsumed := scanLogfmtUnquotedFieldEnd(line, key, valStart, credContext)
		val := line[valStart:vEnd]
		st.evalUnquotedField(key, valStart, vEnd, nextIdx)
		if strings.ContainsAny(val, `"{}\`) {
			invalidLogfmt = true
		}
		i = nextIdx
		afterField = !commaConsumed
	}
	if !credContext {
		return nil, st.hardUnsafeSpans
	}
	if invalidLogfmt {
		return nil, st.hardUnsafeSpans
	}
	st.hardUnsafeSpans = append(st.hardUnsafeSpans, st.framingOnlyUnsafeSpans...)
	if st.failClosedCtx || (len(st.framedSpans) == 0 && len(st.safeStatusSpans) == 0) {
		return nil, st.hardUnsafeSpans
	}
	return &lineLogfmtContext{
		line:            line,
		strSpans:        st.framedSpans,
		safeStatusSpans: st.safeStatusSpans,
	}, st.hardUnsafeSpans
}

func (c *lineLogfmtContext) isSafeStatusString(opStart int) bool {
	if c == nil || len(c.safeStatusSpans) == 0 {
		return false
	}
	idx, found := slices.BinarySearchFunc(c.safeStatusSpans, opStart, func(sp lineJSONStringSpan, target int) int {
		if sp.end < target {
			return -1
		}
		if sp.start >= target {
			return 1
		}
		return 0
	})
	if !found {
		return false
	}
	sp := c.safeStatusSpans[idx]
	return sp.start < opStart && opStart < sp.end
}

func (c *lineLogfmtContext) containingString(opStart, pathStart int) (lineJSONStringSpan, bool) {
	if c == nil || len(c.strSpans) == 0 {
		return lineJSONStringSpan{}, false
	}
	idx, found := slices.BinarySearchFunc(c.strSpans, opStart, func(sp lineJSONStringSpan, target int) int {
		if sp.end < target {
			return -1
		}
		if sp.start >= target {
			return 1
		}
		return 0
	})
	if !found {
		return lineJSONStringSpan{}, false
	}
	sp := c.strSpans[idx]
	if sp.start < opStart && pathStart <= sp.end {
		return sp, true
	}
	return lineJSONStringSpan{}, false
}

func stripSingleTrailingCR(line string, end int) int {
	if end == len(line) && strings.HasSuffix(line, "\r") {
		return end - 1
	}
	return end
}

func scanCredentialPathSegEnd(line string, opStart, pathStart int, jsonCtx *lineJSONObjectContext, logfmtCtx *lineLogfmtContext) int {
	if sp, ok := jsonCtx.containingString(opStart, pathStart); ok {
		return max(pathStart, sp.end)
	}
	if sp, ok := logfmtCtx.containingString(opStart, pathStart); ok {
		return max(pathStart, sp.end)
	}
	return max(pathStart, stripSingleTrailingCR(line, len(line)))
}

func looksLikePathOrQuoteOperandInLine(line string, opStart, pathStart int, jsonCtx *lineJSONObjectContext, logfmtCtx *lineLogfmtContext) bool {
	s := line[pathStart:]
	if startsWithInnerPathOp(s) {
		return false
	}
	if s == "" || s[0] == '"' || s[0] == '\'' || strings.HasPrefix(s, `\"`) ||
		strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) ||
		strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) ||
		strings.HasPrefix(s, "./") || strings.HasPrefix(s, `.\`) ||
		strings.HasPrefix(s, "../") || strings.HasPrefix(s, `..\`) {
		return true
	}
	sp, inValidJSON := jsonCtx.containingString(opStart, pathStart)
	if !inValidJSON {
		if lSp, inLogfmt := logfmtCtx.containingString(opStart, pathStart); inLogfmt {
			return looksLikePathOrQuoteOperand(line[pathStart:lSp.end])
		}
		qRel := scanUnescapedQuoteOrEOL(s)
		if qRel < len(s) {
			if strings.TrimSpace(s[qRel+1:]) != "" {
				return true
			}
			if findClosingJSONEscapedQuote(s[:qRel]) >= 0 {
				return true
			}
			return looksLikePathOrQuoteOperand(s[:qRel])
		}
		if findClosingJSONEscapedQuote(s) >= 0 {
			return true
		}
		return looksLikePathOrQuoteOperand(s)
	}
	op := line[pathStart:sp.end]
	endEsc := findClosingJSONEscapedQuote(op)
	if endEsc < 0 {
		return looksLikePathOrQuoteOperand(op)
	}
	innerCtx, innerOffsets := jsonCtx.innerContext(sp)
	if innerCtx == nil {
		return true
	}
	innerOpStart, ok1 := resolveInnerJSONStringOffset(jsonCtx, sp, innerOffsets, opStart)
	innerPathStart, ok2 := resolveInnerJSONStringOffset(jsonCtx, sp, innerOffsets, pathStart)
	if !ok1 || !ok2 {
		return true
	}
	if _, innerOK := innerCtx.containingString(innerOpStart, innerPathStart); !innerOK {
		return true
	}
	trimmed := strings.TrimSpace(op[:endEsc])
	return trimmed == "" || !isCredentialsProseOperand(trimmed)
}

func coveringUnsafeLogfmtSpan(unsafeSpans []diagSpan, pos int) (diagSpan, bool) {
	for _, sp := range unsafeSpans {
		if pos >= sp.start && pos < sp.end {
			return sp, true
		}
	}
	return diagSpan{}, false
}

func trimTrailingJSONSuffixLabel(prefix string) string {
	trimmed := strings.TrimRight(prefix, " \t")
	if !strings.HasSuffix(trimmed, ":") {
		return prefix
	}
	labelEnd := len(trimmed) - 1
	labelStart := labelEnd
	for labelStart > 0 && trimmed[labelStart-1] != ' ' && trimmed[labelStart-1] != '\t' {
		labelStart--
	}
	label := trimmed[labelStart:labelEnd]
	if label == "" || !isSafeLogfmtKeyName(label) || isUnsafeLoggerSegmentName(label) ||
		strings.ContainsAny(label, `="'/\:`) || hasDisallowedCredentialFileExt(label) {
		return prefix
	}
	if reDiagPathOpPrefix.MatchString(label + ": ") {
		return prefix
	}
	for i := 0; i < len(label); i++ {
		if !isLogfmtKeyByte(label[i]) {
			return prefix
		}
	}
	return strings.TrimRight(trimmed[:labelStart], " \t")
}

func collectCollectorPathErrorSpansInLine(line string, lineOffset int) []diagSpan {
	hasCandOrOp := strings.IndexByte(line, 'c') >= 0 || strings.IndexByte(line, 'C') >= 0 ||
		strings.Contains(line, "open {")
	hasEq := strings.IndexByte(line, '=') >= 0
	if !hasCandOrOp && !hasEq {
		return nil
	}
	hasCredContext := false
	if hasCandOrOp {
		lower := strings.ToLower(line)
		hasCredContext = strings.Contains(lower, "credentials") ||
			strings.Contains(line, "open {") ||
			strings.Contains(line, `open {\"`) ||
			strings.Contains(line, "CreateFile {") ||
			strings.Contains(line, `CreateFile {\"`)
	}
	if !hasCredContext {
		if !hasEq {
			return nil
		}
		scanLine := line
		if jsonCtx := buildLineJSONObjectContext(line); jsonCtx != nil {
			if jsonCtx.objStart <= 0 {
				return nil
			}
			scanLine = line[:jsonCtx.objStart]
			if strings.IndexByte(scanLine, '=') < 0 {
				return nil
			}
		}
		return collectStandaloneLogfmtCredentialSpans(scanLine, lineOffset)
	}

	jsonCtx := buildLineJSONObjectContext(line)
	var logfmtCtx *lineLogfmtContext
	var unsafeLogfmtSiblingSpans []diagSpan
	if jsonCtx == nil {
		logfmtCtx, unsafeLogfmtSiblingSpans = buildLineLogfmtContextWithSiblingSpans(line)
	} else if jsonCtx.objStart > 0 && hasEq && strings.IndexByte(line[:jsonCtx.objStart], '=') >= 0 {
		prefix := trimTrailingJSONSuffixLabel(line[:jsonCtx.objStart])
		logfmtCtx, unsafeLogfmtSiblingSpans = buildLineLogfmtContextWithSiblingSpans(prefix)
	}
	var spans []diagSpan
	cursor := 0
	for cursor < len(line) {
		loc := reDiagPathOpPrefix.FindStringIndex(line[cursor:])
		if loc == nil {
			break
		}
		op := line[cursor+loc[0] : cursor+loc[1]]
		opStart := cursor + loc[0]
		pathStart := cursor + loc[1]
		if cov, covered := coveringUnsafeLogfmtSpan(unsafeLogfmtSiblingSpans, opStart); covered {
			cursor = max(pathStart, cov.end)
			continue
		}
		if logfmtCtx.isSafeStatusString(opStart) {
			cursor = pathStart
			continue
		}
		if strings.Contains(strings.ToLower(op), "credentials") && !looksLikePathOrQuoteOperandInLine(line, opStart, pathStart, jsonCtx, logfmtCtx) {
			cursor = pathStart
			continue
		}
		if strings.HasPrefix(line[pathStart:], `\"`) {
			qStart := pathStart + 2
			endRel := findClosingJSONEscapedQuote(line[qStart:])
			if endRel >= 0 {
				if endRel > 0 {
					spans = append(spans, diagSpan{
						start: lineOffset + qStart,
						end:   lineOffset + qStart + endRel,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
				cursor = qStart + endRel + 2
				continue
			}
			// Fallback: unclosed JSON-escaped path has no closing delimiter yet,
			// so redact up to the next unescaped '"' or EOL without leaving filename suffixes behind.
			segEnd := max(qStart, stripSingleTrailingCR(line, qStart+scanUnescapedQuoteOrEOL(line[qStart:])))
			if segEnd > qStart {
				spans = append(spans, diagSpan{
					start: lineOffset + qStart,
					end:   lineOffset + segEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			cursor = max(qStart+1, segEnd)
			continue
		}
		if pathStart < len(line) && line[pathStart] == '"' {
			qStart := pathStart + 1
			if endRel := findClosingDoubleQuote(line[qStart:]); endRel >= 0 {
				if endRel > 0 {
					spans = append(spans, diagSpan{
						start: lineOffset + qStart,
						end:   lineOffset + qStart + endRel,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
				cursor = qStart + endRel + 1
				continue
			}
			segEnd := qStart
			for segEnd < len(line) && line[segEnd] != '\n' {
				segEnd++
			}
			segEnd = max(qStart, stripSingleTrailingCR(line, segEnd))
			if segEnd > qStart {
				spans = append(spans, diagSpan{
					start: lineOffset + qStart,
					end:   lineOffset + segEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			cursor = max(qStart+1, segEnd)
			continue
		}
		// Scan to the validated enclosing JSON/logfmt string closing quote or end of line.
		segEnd := scanCredentialPathSegEnd(line, opStart, pathStart, jsonCtx, logfmtCtx)
		if segEnd <= pathStart {
			cursor = pathStart + 1
			continue
		}
		seg := line[pathStart:segEnd]
		// Strip trailing ": <os errno>" only when prefixed with ": " and non-path suffix.
		pathEnd := segEnd
		if colonIdx := strings.LastIndex(seg, ": "); colonIdx >= 0 {
			lhs := strings.TrimSpace(seg[:colonIdx])
			errnoSuffix := seg[colonIdx+2:]
			if shouldStripTrailingErrnoSuffix(lhs, errnoSuffix) {
				pathEnd = pathStart + colonIdx
			}
		}
		if pathEnd > pathStart {
			spans = append(spans, diagSpan{
				start: lineOffset + pathStart,
				end:   lineOffset + pathEnd,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
		if pathEnd <= pathStart {
			cursor = pathStart + 1
		} else {
			cursor = pathEnd
		}
	}
	for _, sp := range unsafeLogfmtSiblingSpans {
		spans = append(spans, diagSpan{
			start: lineOffset + sp.start,
			end:   lineOffset + sp.end,
			kind:  sp.kind,
			repl:  sp.repl,
		})
	}
	return spans
}

func isComponentIDTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-' || b == '@'
}

func hasQualifiedComponentSlash(target string) bool {
	if strings.Contains(target, "/") {
		return true
	}
	if strings.Contains(target, "%2F") || strings.Contains(target, "%2f") {
		return true
	}
	return strings.Contains(target, `\u002f`) || strings.Contains(target, `\u002F`)
}

func jsonEncodeInner(s string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return ""
	}
	trimmed := strings.TrimSpace(buf.String())
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return ""
	}
	return trimmed[1 : len(trimmed)-1]
}

func lowerPercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexByte(s[i+1]) && isHexByte(s[i+2]) {
			b.WriteByte('%')
			b.WriteByte(lowerASCIIHex(s[i+1]))
			b.WriteByte(lowerASCIIHex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func lowerASCIIHex(b byte) byte {
	if b >= 'A' && b <= 'F' {
		return b + ('a' - 'A')
	}
	return b
}

func buildExporterIDRedactionForms(id string) []string {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	seen := make(map[string]struct{}, 24)
	var forms []string
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		forms = append(forms, s)
	}
	addJSONVariants := func(s string) {
		for _, escHTML := range []bool{false, true} {
			if j1 := jsonEncodeInner(s, escHTML); j1 != "" {
				add(j1)
				for _, escHTML2 := range []bool{false, true} {
					if j2 := jsonEncodeInner(j1, escHTML2); j2 != "" && j2 != j1 {
						add(j2)
					}
				}
			}
		}
	}
	addSlashUnicodeVariants := func(s string) {
		if !strings.ContainsRune(s, '/') {
			return
		}
		for _, slashEsc := range []string{`\u002f`, `\u002F`} {
			variant := strings.ReplaceAll(s, "/", slashEsc)
			add(variant)
			addJSONVariants(variant)
		}
	}
	add(id)
	addJSONVariants(id)
	addSlashUnicodeVariants(id)
	if htmlEsc := jsonEncodeInner(id, true); htmlEsc != "" && htmlEsc != id {
		addSlashUnicodeVariants(htmlEsc)
	}
	if q := strconv.Quote(id); len(q) >= 2 {
		qInner := q[1 : len(q)-1]
		add(qInner)
		addSlashUnicodeVariants(qInner)
		if q2 := strconv.Quote(qInner); len(q2) >= 2 {
			add(q2[1 : len(q2)-1])
		}
	}
	percentBases := []string{
		url.PathEscape(id),
		url.QueryEscape(id),
	}
	if strings.ContainsRune(id, '/') {
		percentBases = append(percentBases,
			strings.ReplaceAll(id, "/", "%2F"),
			strings.ReplaceAll(id, "/", "%2f"),
		)
	}
	for _, escaped := range percentBases {
		add(escaped)
		addJSONVariants(escaped)
		if lower := lowerPercentHex(escaped); lower != escaped {
			add(lower)
			addJSONVariants(lower)
		}
	}
	slices.SortFunc(forms, func(a, b string) int {
		if len(a) != len(b) {
			return cmp.Compare(len(b), len(a))
		}
		return strings.Compare(a, b)
	})
	return forms
}

type diagSpanKind int

const (
	diagSpanExporterID diagSpanKind = iota + 1
	diagSpanCred
	diagSpanPEM
)

type diagSpan struct {
	start int
	end   int
	kind  diagSpanKind
	repl  string
}

func componentIDBoundaryOK(raw string, idx, end int, isQualified bool) bool {
	leftOK := idx == 0
	if !leftOK {
		prev := raw[idx-1]
		switch {
		case isComponentIDTokenChar(prev):
			leftOK = false
		case prev == '.':
			// Qualified type/name IDs can appear after confmap section prefixes
			// (e.g. exporters.bigquery/east), while bare type IDs stay protected
			// inside dotted hostnames.
			leftOK = isQualified
		case prev == '/':
			// Qualified type/name IDs can appear after path prefixes
			// (e.g. exporters/bigquery/east), but never directly after "://".
			leftOK = isQualified && (idx < 2 || raw[idx-2] != '/')
		default:
			leftOK = true
		}
	}
	rightOK := end == len(raw)
	if !rightOK {
		next := raw[end]
		switch {
		case isComponentIDTokenChar(next):
			rightOK = false
		case next == '.':
			// Allow trailing sentence punctuation ("... bigquery/east."), while
			// blocking dotted hostnames and dotted names ("bigquery/east.canary").
			rightOK = end+1 == len(raw) || !isComponentIDTokenChar(raw[end+1])
		case next == '/':
			// Qualified type/name IDs can precede path suffixes
			// (e.g. bigquery/east/logs), while bare type IDs stay protected
			// inside URL paths (e.g. /bigquery/v2).
			rightOK = isQualified
		default:
			rightOK = true
		}
	}
	return leftOK && rightOK
}

func collectExporterIDSpans(raw string, forms []string) []diagSpan {
	if raw == "" || len(forms) == 0 {
		return nil
	}
	var spans []diagSpan
	for _, target := range forms {
		if target == "" {
			continue
		}
		isQualified := hasQualifiedComponentSlash(target)
		pos := 0
		for pos <= len(raw)-len(target) {
			rel := strings.Index(raw[pos:], target)
			if rel < 0 {
				break
			}
			idx := pos + rel
			end := idx + len(target)
			if componentIDBoundaryOK(raw, idx, end, isQualified) {
				spans = append(spans, diagSpan{
					start: idx,
					end:   end,
					kind:  diagSpanExporterID,
					repl:  interpolatedExporterPlaceholder,
				})
				pos = end
			} else {
				pos = idx + 1
			}
		}
	}
	return spans
}

func collectLiteralSecretSpans(raw string, secrets []string) []diagSpan {
	if raw == "" || len(secrets) == 0 {
		return nil
	}
	var spans []diagSpan
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		pos := 0
		for pos <= len(raw)-len(secret) {
			rel := strings.Index(raw[pos:], secret)
			if rel < 0 {
				break
			}
			idx := pos + rel
			spans = append(spans, diagSpan{
				start: idx,
				end:   idx + len(secret),
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
			pos = idx + 1
		}
	}
	return spans
}

func parseASCII2Digits(a, b byte) (int, bool) {
	if a < '0' || a > '9' || b < '0' || b > '9' {
		return 0, false
	}
	return int(a-'0')*10 + int(b-'0'), true
}

func hasISO8601DateTimeParts(s string) bool {
	if len(s) != 19 || s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != ' ') || s[13] != ':' || s[16] != ':' {
		return false
	}
	yHi, ok0 := parseASCII2Digits(s[0], s[1])
	yLo, ok1 := parseASCII2Digits(s[2], s[3])
	mon, ok2 := parseASCII2Digits(s[5], s[6])
	day, ok3 := parseASCII2Digits(s[8], s[9])
	hour, ok4 := parseASCII2Digits(s[11], s[12])
	minVal, ok5 := parseASCII2Digits(s[14], s[15])
	sec, ok6 := parseASCII2Digits(s[17], s[18])
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return false
	}
	year := yHi*100 + yLo
	if mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || minVal > 59 || sec > 59 {
		return false
	}
	parsed := time.Date(year, time.Month(mon), day, hour, minVal, sec, 0, time.UTC)
	return parsed.Year() == year && int(parsed.Month()) == mon && parsed.Day() == day &&
		parsed.Hour() == hour && parsed.Minute() == minVal && parsed.Second() == sec
}

func isUnbracketedTimestampTokenDelim(s string, i int) bool {
	return s[i] == ' ' || s[i] == '\t' || (s[i] == '\r' && i == len(s)-1)
}

func isTimestampStructuredLevelToken(tok string) bool {
	if tok == "" || len(tok) > 12 {
		return false
	}
	trimmed := strings.TrimSuffix(tok, ":")
	if len(trimmed) >= 3 && trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']' {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	switch strings.ToLower(trimmed) {
	case "trace", "debug", "info", "warn", "warning", "error", "dpanic", "panic", "fatal":
		return true
	default:
		return false
	}
}

func hasISO8601TimestampPrefix(s string) bool {
	return hasISO8601TimestampPrefixWithDelim(s, false)
}

func hasISO8601TimestampPrefixWithDelim(s string, requireTrailingDelim bool) bool {
	if len(s) < 19 || !hasISO8601DateTimeParts(s[:19]) {
		return false
	}
	hasTrailingHorizDelim := func(pos int) bool {
		return pos < len(s) && (s[pos] == ' ' || s[pos] == '\t')
	}
	tokEnd := 19
	for tokEnd < len(s) && !isUnbracketedTimestampTokenDelim(s, tokEnd) {
		tokEnd++
	}
	hasZone, ok := parseTimestampZoneSuffix(s[19:tokEnd])
	if !ok {
		return false
	}
	if hasZone {
		return !requireTrailingDelim || hasTrailingHorizDelim(tokEnd)
	}
	if tokEnd >= len(s) || (s[tokEnd] != ' ' && s[tokEnd] != '\t') {
		return false
	}
	nextStart := tokEnd
	for nextStart < len(s) && (s[nextStart] == ' ' || s[nextStart] == '\t') {
		nextStart++
	}
	if nextStart >= len(s) {
		return false
	}
	nextTokEnd := nextStart
	for nextTokEnd < len(s) && !isUnbracketedTimestampTokenDelim(s, nextTokEnd) {
		nextTokEnd++
	}
	nextTok := s[nextStart:nextTokEnd]
	if isTimestampStructuredLevelToken(nextTok) {
		return !requireTrailingDelim || hasTrailingHorizDelim(nextTokEnd)
	}
	if s[tokEnd] == ' ' {
		if nextHasZone, nextOK := parseTimestampZoneSuffix(" " + nextTok); nextOK && nextHasZone {
			return !requireTrailingDelim || hasTrailingHorizDelim(nextTokEnd)
		}
	}
	return false
}

func isValidBracketTimestampZoneAbbr(abbr string) bool {
	switch abbr {
	case "UTC", "GMT", "PST", "PDT", "MST", "MDT", "CST", "CDT", "EST", "EDT", "CET", "CEST", "IST", "JST", "BST":
		return true
	default:
		return false
	}
}

func parseTimestampZoneSuffix(suffix string) (hasZone bool, ok bool) {
	if suffix == "" {
		return false, true
	}
	if len(suffix) > 20 {
		return false, false
	}
	rest := suffix
	if rest[0] == '.' || rest[0] == ',' {
		rest = rest[1:]
		digits := 0
		for digits < len(rest) && digits < 9 && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		if digits == 0 {
			return false, false
		}
		rest = rest[digits:]
		if rest == "" {
			return false, true
		}
	}
	if rest[0] == ' ' {
		rest = rest[1:]
		if rest == "" {
			return false, false
		}
		if isValidBracketTimestampZoneAbbr(rest) {
			return true, true
		}
	}
	if rest == "Z" || rest == "z" {
		return true, true
	}
	if rest[0] != '+' && rest[0] != '-' {
		return false, false
	}
	rest = rest[1:]
	if len(rest) < 2 {
		return false, false
	}
	hh, okH := parseASCII2Digits(rest[0], rest[1])
	if !okH || hh > 23 {
		return false, false
	}
	rest = rest[2:]
	if rest != "" {
		switch {
		case rest[0] == ':':
			if len(rest) < 3 {
				return false, false
			}
			mm, okM := parseASCII2Digits(rest[1], rest[2])
			if !okM || mm > 59 {
				return false, false
			}
			rest = rest[3:]
		case len(rest) >= 2 && rest[0] >= '0' && rest[0] <= '9':
			mm, okM := parseASCII2Digits(rest[0], rest[1])
			if !okM || mm > 59 {
				return false, false
			}
			rest = rest[2:]
		case rest[0] == ' ':
		default:
			return false, false
		}
	}
	if rest == "" {
		return true, true
	}
	valid := len(rest) > 1 && rest[0] == ' ' && isValidBracketTimestampZoneAbbr(rest[1:])
	return valid, valid
}

func isValidTimestampZoneSuffix(suffix string) bool {
	_, ok := parseTimestampZoneSuffix(suffix)
	return ok
}

func isValidBracketTimestampPrefix(trimmed string) bool {
	return isValidBracketTimestampPrefixWithDelim(trimmed, false)
}

func isValidBracketTimestampPrefixWithDelim(trimmed string, requireTrailingDelim bool) bool {
	if len(trimmed) < 21 || trimmed[0] != '[' {
		return false
	}
	closeRel := strings.IndexByte(trimmed[1:], ']')
	if closeRel < 19 || closeRel > 39 {
		return false
	}
	inner := trimmed[1 : 1+closeRel]
	if !hasISO8601DateTimeParts(inner[:19]) {
		return false
	}
	if !isValidTimestampZoneSuffix(inner[19:]) {
		return false
	}
	afterIdx := 1 + closeRel + 1
	if afterIdx < len(trimmed) {
		return trimmed[afterIdx] == ' ' || trimmed[afterIdx] == '\t'
	}
	return !requireTrailingDelim
}

func hasZapLogLevelPrefix(trimmed string) bool {
	for _, zapLevel := range []string{"DEBUG\t", "INFO\t", "WARN\t", "ERROR\t", "DPANIC\t", "PANIC\t", "FATAL\t"} {
		if strings.HasPrefix(trimmed, zapLevel) {
			return true
		}
	}
	return false
}

func isFreshOverlongDiagRecordPrefix(prefix string) bool {
	trimmed := strings.TrimLeft(prefix, " \t\r")
	if trimmed == "" {
		return false
	}
	// Never match '{' on a truncated 4 KiB prefix of an overlong line; fail closed.
	return isValidBracketTimestampPrefixWithDelim(trimmed, true) ||
		hasISO8601TimestampPrefixWithDelim(trimmed, true) ||
		hasZapLogLevelPrefix(trimmed)
}

func startsWithQuotedDiagSecretPrefix(s string, escapedJSON bool) bool {
	if s == "" {
		return false
	}
	var prefixes []*regexp.Regexp
	if escapedJSON {
		prefixes = []*regexp.Regexp{
			reDiagJSONSecretEscapedPrefix,
			reDiagUnsupportedTypeEscapedPrefix,
			reDiagCredFileQuotedEscapedPrefix,
		}
	} else {
		prefixes = []*regexp.Regexp{
			reDiagJSONSecretPlainPrefix,
			reDiagUnsupportedTypePlainPrefix,
			reDiagCredFileQuotedPlainPrefix,
		}
	}
	for _, re := range prefixes {
		if loc := re.FindStringIndex(s); loc != nil && loc[0] == 0 {
			return true
		}
	}
	return false
}

func isValidStructuredLogLevelValue(val any) bool {
	s, ok := val.(string)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "trace", "debug", "info", "notice", "warn", "warning", "error", "err",
		"dpanic", "panic", "fatal", "critical", "alert", "emergency":
		return true
	default:
		return false
	}
}

func isValidStructuredLogTimestampValue(val any) bool {
	switch v := val.(type) {
	case float64:
		return v >= 1_000_000_000 && v <= 1e19
	case string:
		return len(v) >= 19 && hasISO8601DateTimeParts(v[:19]) && isValidTimestampZoneSuffix(v[19:])
	default:
		return false
	}
}

func hasStructuredLogJSONEnvelope(obj map[string]any) bool {
	if len(obj) == 0 {
		return false
	}
	hasAnchor := false
	envelopeCount := 0
	for k, v := range obj {
		switch strings.ToLower(k) {
		case "level", "severity":
			if isValidStructuredLogLevelValue(v) {
				return true
			}
		case "ts", "timestamp", "time":
			if isValidStructuredLogTimestampValue(v) {
				return true
			}
		case "logger", "caller":
			if s, ok := v.(string); ok && s != "" && !strings.ContainsAny(s, "\"\r\n") {
				hasAnchor = true
				envelopeCount++
			}
		case "msg", "message", "error", "stacktrace", "otelcol.component.id":
			envelopeCount++
		}
	}
	return hasAnchor && envelopeCount >= 2
}

func isFreshDiagStructuredRecordLine(line string) bool {
	trimmed := strings.Trim(line, " \t\r")
	if trimmed == "" {
		return false
	}
	switch trimmed[0] {
	case '{':
		if len(trimmed) < 2 || trimmed[len(trimmed)-1] != '}' {
			return false
		}
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) != nil {
			return false
		}
		return hasStructuredLogJSONEnvelope(obj)
	case '[':
		return isValidBracketTimestampPrefix(trimmed)
	}
	return hasISO8601TimestampPrefix(trimmed) || hasZapLogLevelPrefix(trimmed)
}

func stripHTTPHeaderLeafIndexSuffix(leaf string) string {
	for {
		if strings.HasSuffix(leaf, "]") {
			if open := strings.LastIndexByte(leaf, '['); open > 0 && open+1 < len(leaf)-1 && isAllASCIIDigits(leaf[open+1:len(leaf)-1]) {
				leaf = leaf[:open]
				continue
			}
		}
		if dot := strings.LastIndexByte(leaf, '.'); dot > 0 && dot+1 < len(leaf) && isAllASCIIDigits(leaf[dot+1:]) {
			leaf = leaf[:dot]
			continue
		}
		break
	}
	return leaf
}

func hasCredentialLeafSuffix(leaf string) bool {
	for _, suf := range []string{
		"_authorization", "-authorization",
		"_password", "-password",
		"_passwd", "-passwd",
		"_passphrase", "-passphrase",
		"_cookie", "-cookie",
		"_bearer", "-bearer",
		"_jwt", "-jwt",
		"_jwt_assertion", "-jwt-assertion",
		"_secret", "-secret",
		"_api_key", "-api-key",
		"_auth_token", "-auth-token",
		"_access_token", "-access-token",
		"_refresh_token", "-refresh-token",
		"_id_token", "-id-token",
		"_subject_token", "-subject-token",
		"_actor_token", "-actor-token",
		"_session_token", "-session-token",
		"_bearer_token", "-bearer-token",
		"_api_token", "-api-token",
	} {
		if strings.HasSuffix(leaf, suf) {
			return true
		}
	}
	return false
}

func stripHTTPHeaderKeyPrefix(low string) (leaf string, ok bool) {
	for _, hdrPrefix := range []string{
		"http.request.header.", "http.request.headers.",
		"http.response.header.", "http.response.headers.",
		"http.header.", "http.headers.",
		"request.header.", "request.headers.",
		"response.header.", "response.headers.",
		"req.header.", "req.headers.",
		"resp.header.", "resp.headers.",
		"header.", "headers.",
		"http_request_header_", "http_request_headers_",
		"http_response_header_", "http_response_headers_",
		"http_header_", "http_headers_",
		"request_header_", "request_headers_",
		"response_header_", "response_headers_",
		"req_header_", "req_headers_",
		"resp_header_", "resp_headers_",
		"http-request-header-", "http-response-header-",
		"http-header-", "request-header-", "response-header-",
	} {
		if strings.HasPrefix(low, hdrPrefix) {
			return low[len(hdrPrefix):], true
		}
	}
	return "", false
}

func isHTTPHeaderCredentialLeaf(leaf string) bool {
	leaf = stripHTTPHeaderLeafIndexSuffix(leaf)
	switch leaf {
	case "authorization", "proxy-authorization", "proxy_authorization",
		"cookie", "cookie2", "set-cookie", "set_cookie", "set-cookie2", "set_cookie2",
		"x-api-key", "x_api_key", "api-key", "api_key",
		"x-goog-api-key", "x_goog_api_key",
		"x-goog-iap-jwt-assertion", "x_goog_iap_jwt_assertion",
		"iap-jwt-assertion", "iap_jwt_assertion", "jwt-assertion", "jwt_assertion",
		"x-auth-token", "x_auth_token", "x-api-token", "x_api_token",
		"x-csrf-token", "x_csrf_token", "x-xsrf-token", "x_xsrf_token",
		"x-amz-security-token", "x_amz_security_token",
		"secret", "client_secret", "client-secret",
		"password", "passwd", "passphrase", "auth", "bearer", "jwt":
		return true
	}
	return hasCredentialLeafSuffix(leaf)
}

func isExplicitStandaloneCredentialLeaf(leaf string) bool {
	switch leaf {
	case "password", "passwd", "passphrase", "secret", "client_secret",
		"signing_secret", "hmac_secret", "webhook_secret", "jwt_secret",
		"session_secret", "shared_secret", "api_secret",
		"authorization", "proxy-authorization", "proxy_authorization",
		"bearer", "jwt",
		"x-goog-iap-jwt-assertion", "x_goog_iap_jwt_assertion",
		"iap-jwt-assertion", "iap_jwt_assertion", "jwt-assertion", "jwt_assertion",
		"x-api-key", "x_api_key", "api-key", "api_key",
		"x-goog-api-key", "x_goog_api_key",
		"x-auth-token", "x_auth_token", "x-api-token", "x_api_token",
		"x-csrf-token", "x_csrf_token", "x-xsrf-token", "x_xsrf_token",
		"x-amz-security-token", "x_amz_security_token",
		"access_token", "access-token", "refresh_token", "refresh-token",
		"id_token", "id-token", "subject_token", "subject-token",
		"actor_token", "actor-token", "session_token", "session-token",
		"auth_token", "auth-token", "bearer_token", "bearer-token",
		"api_token", "api-token", "oauth_token", "oauth-token",
		"private_key", "private_key_id",
		"credentials_json", "credentials_file", "credential_file",
		"cookie", "cookie2", "set-cookie", "set_cookie", "set-cookie2", "set_cookie2",
		"client_email", "impersonate", "impersonate_service_account":
		return true
	}
	return hasCredentialLeafSuffix(leaf)
}

func isExplicitStandaloneCredentialLogfmtKey(key string) bool {
	low := strings.ToLower(key)
	if hdrLeaf, ok := stripHTTPHeaderKeyPrefix(low); ok && isHTTPHeaderCredentialLeaf(hdrLeaf) {
		return true
	}
	baseLow := stripHTTPHeaderLeafIndexSuffix(low)
	if isExplicitStandaloneCredentialLeaf(baseLow) {
		return true
	}
	if dot := strings.LastIndexByte(baseLow, '.'); dot >= 0 && dot+1 < len(baseLow) {
		return isExplicitStandaloneCredentialLeaf(baseLow[dot+1:])
	}
	return false
}

func isCredentialBearingLogfmtKey(key string) bool {
	if !isSafeLogfmtKeyName(key) || isExplicitStandaloneCredentialLogfmtKey(key) {
		return true
	}
	low := strings.ToLower(key)
	baseLow := stripHTTPHeaderLeafIndexSuffix(low)
	switch baseLow {
	case "auth", "client_id", "audience", "private":
		return true
	}
	if dot := strings.LastIndexByte(baseLow, '.'); dot >= 0 && dot+1 < len(baseLow) {
		if baseLow[dot+1:] == "client_id" {
			return true
		}
	}
	return false
}

func hasExplicitBackslashPath(val string) bool {
	if strings.IndexByte(val, '\\') < 0 {
		return false
	}
	if len(val) >= 3 && val[0] == '\\' && val[1] == '\\' && val[2] != '"' && val[2] != '\\' {
		return true
	}
	for i := 0; i < len(val); i++ {
		if val[i] != '\\' {
			continue
		}
		if i+1 >= len(val) {
			return true
		}
		switch val[i+1] {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't', 'u':
			i++
		default:
			return true
		}
	}
	return false
}

func hasUnsafeLogfmtFilenameOperandInSuffix(key, val string) bool {
	if isSafeLogfmtCallerSourceLocation(key, val) || isSafeLogfmtLoggerIdentifier(key, val) {
		return false
	}
	if strings.EqualFold(key, "logger") && strings.ContainsRune(val, '.') {
		return true
	}
	if hasDisallowedCredentialFileExt(val) || strings.IndexByte(val, '/') >= 0 || hasWindowsDrivePrefixAnywhere(val) || hasExplicitBackslashPath(val) {
		return true
	}
	if loc := reDiagPathOpPrefix.FindStringIndex(val); loc != nil && looksLikePathOrQuoteOperand(val[loc[1]:]) {
		return true
	}
	return false
}

func parseLogfmtTailAndCollectSpans(line string, gapStartRel, lineAbsOffset int) (valid bool, lastFieldRel int, spans []diagSpan) {
	if gapStartRel < 0 || gapStartRel >= len(line) {
		return false, 0, nil
	}
	i := gapStartRel
	count := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) || isTrailingLineCR(line, i) {
			break
		}
		kEnd, _ := scanLogfmtKeyEnd(line, i, len(line))
		if kEnd == i || kEnd >= len(line) || line[kEnd] != '=' {
			return false, 0, nil
		}
		lastFieldRel = i
		key := line[i:kEnd]
		valStart := kEnd + 1
		if valStart >= len(line) || isTrailingLineCR(line, valStart) {
			return false, 0, nil
		}
		if line[valStart] == '"' {
			rel := scanUnescapedQuoteOrEOL(line[valStart+1:])
			closeQ := valStart + 1 + rel
			if closeQ >= len(line) {
				return false, 0, nil
			}
			if closeQ+1 < len(line) && line[closeQ+1] != ' ' && line[closeQ+1] != '\t' && !isTrailingLineCR(line, closeQ+1) {
				return false, 0, nil
			}
			val := line[valStart+1 : closeQ]
			if closeQ > valStart+1 && (isCredentialBearingLogfmtKey(key) || hasUnsafeLogfmtFilenameOperandInSuffix(key, val)) {
				spans = append(spans, diagSpan{
					start: lineAbsOffset + valStart + 1,
					end:   lineAbsOffset + closeQ,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			i = closeQ + 1
		} else {
			vEnd := valStart
			for vEnd < len(line) && line[vEnd] != ' ' && line[vEnd] != '\t' && !isTrailingLineCR(line, vEnd) {
				vEnd++
			}
			val := line[valStart:vEnd]
			if vEnd == valStart || strings.ContainsAny(val, `"{}\`) {
				return false, 0, nil
			}
			if isCredentialBearingLogfmtKey(key) || hasUnsafeLogfmtFilenameOperandInSuffix(key, val) {
				spans = append(spans, diagSpan{
					start: lineAbsOffset + valStart,
					end:   lineAbsOffset + vEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			i = vEnd
		}
		count++
	}
	if count == 0 {
		return false, 0, nil
	}
	return true, lastFieldRel, spans
}

type logfmtPrefixScanner struct {
	pos         int
	inQuoted    bool
	inEsc       bool
	expectSpace bool
	invalid     bool
	unknown     bool
}

func nextLineStartsStructuredRecord(s string, lineStart int) bool {
	if lineStart >= len(s) {
		return false
	}
	lineEnd := len(s)
	if nl := strings.IndexByte(s[lineStart:], '\n'); nl >= 0 {
		lineEnd = lineStart + nl
	}
	return isFreshDiagStructuredRecordLine(s[lineStart:lineEnd])
}

func (sc *logfmtPrefixScanner) advanceTo(s string, target int) bool {
	if target <= sc.pos {
		return sc.inQuoted && !sc.invalid && !sc.unknown
	}
	resetAtLineStart := func(lineStart int) {
		*sc = logfmtPrefixScanner{
			pos:     lineStart,
			unknown: sc.unknown && !nextLineStartsStructuredRecord(s, lineStart),
		}
	}
	for sc.pos < target {
		if sc.unknown || sc.invalid {
			nl := strings.IndexByte(s[sc.pos:target], '\n')
			if nl < 0 {
				sc.pos = target
				return false
			}
			resetAtLineStart(sc.pos + nl + 1)
			continue
		}
		if sc.inQuoted {
			p := sc.pos
			didReset := false
			for p < target {
				b := s[p]
				if sc.inEsc {
					sc.inEsc = false
					if b == '\n' {
						if nextLineStartsStructuredRecord(s, p+1) {
							resetAtLineStart(p + 1)
							didReset = true
							break
						}
					}
					p++
					continue
				}
				if b == '\n' {
					if nextLineStartsStructuredRecord(s, p+1) {
						resetAtLineStart(p + 1)
						didReset = true
						break
					}
					p++
					continue
				}
				if b == '\\' {
					sc.inEsc = true
					p++
					continue
				}
				if b == '"' {
					sc.inQuoted = false
					sc.expectSpace = true
					p++
					break
				}
				p++
			}
			if !didReset {
				sc.pos = p
			}
			continue
		}
		if sc.expectSpace {
			if s[sc.pos] == '\n' {
				resetAtLineStart(sc.pos + 1)
				continue
			}
			if s[sc.pos] == '\r' && sc.pos+1 < target && s[sc.pos+1] == '\n' {
				resetAtLineStart(sc.pos + 2)
				continue
			}
			if s[sc.pos] != ' ' && s[sc.pos] != '\t' {
				sc.invalid = true
				continue
			}
			sc.expectSpace = false
		}
		for sc.pos < target && (s[sc.pos] == ' ' || s[sc.pos] == '\t') {
			sc.pos++
		}
		if sc.pos >= target {
			return false
		}
		if s[sc.pos] == '\n' {
			resetAtLineStart(sc.pos + 1)
			continue
		}
		if s[sc.pos] == '\r' {
			if sc.pos+1 < target && s[sc.pos+1] == '\n' {
				resetAtLineStart(sc.pos + 2)
				continue
			}
			sc.invalid = true
			continue
		}
		kEnd, incomplete := scanLogfmtKeyEnd(s, sc.pos, target)
		if incomplete {
			return false
		}
		if kEnd == sc.pos || s[kEnd] != '=' {
			sc.invalid = true
			continue
		}
		valStart := kEnd + 1
		if valStart >= target {
			return false
		}
		if s[valStart] == '"' {
			sc.inQuoted = true
			sc.inEsc = false
			sc.pos = valStart + 1
			continue
		}
		vEnd := valStart
		invalidVal := false
		for vEnd < target && s[vEnd] != ' ' && s[vEnd] != '\t' && s[vEnd] != '\n' && s[vEnd] != '\r' {
			switch s[vEnd] {
			case '"', '{', '}', '\\':
				sc.invalid = true
				sc.pos = vEnd + 1
				invalidVal = true
			}
			if invalidVal {
				break
			}
			vEnd++
		}
		if invalidVal {
			continue
		}
		if vEnd == target {
			return false
		}
		sc.pos = vEnd
	}
	return sc.inQuoted && !sc.invalid && !sc.unknown
}

type logfmtTailLineCache struct {
	lineStart         int
	lineEnd           int
	hasTrimmedEnd     bool
	trimmedEndAbs     int
	valid             bool
	validFromAbs      int
	lastFieldAbsStart int
	emitted           bool
	emittedFromAbs    int
	invalidAtAbs      int
	trimScans         int
	trimBytesScanned  int
}

func isJSONContainerString(s string) bool {
	lo := 0
	hi := len(s)
	for lo < hi && (s[lo] == ' ' || s[lo] == '\t' || s[lo] == '\r') {
		lo++
	}
	for hi > lo && (s[hi-1] == ' ' || s[hi-1] == '\t' || s[hi-1] == '\r') {
		hi--
	}
	if hi-lo < 2 {
		return false
	}
	trimmed := s[lo:hi]
	if (trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}') && (trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']') {
		return false
	}
	return json.Valid([]byte(trimmed))
}

func findEscapedQuoteOuterCloseWithTailCache(
	raw string,
	lineAbsStart, lineAbsEndNoCR, sliceAbsStart int,
	allowLogfmtTail, collectSuffixSpans bool,
	tailCache *logfmtTailLineCache,
) (bareRel int, extraSpans []diagSpan) {
	sameLine := tailCache != nil && tailCache.lineStart == lineAbsStart && tailCache.lineEnd == lineAbsEndNoCR && tailCache.hasTrimmedEnd
	var trimmedEndAbs int
	if sameLine {
		trimmedEndAbs = tailCache.trimmedEndAbs
	} else {
		trimmedEndAbs = lineAbsEndNoCR
		for trimmedEndAbs > lineAbsStart && (raw[trimmedEndAbs-1] == ' ' || raw[trimmedEndAbs-1] == '\t' || raw[trimmedEndAbs-1] == '\r') {
			trimmedEndAbs--
		}
		if tailCache != nil {
			tailCache.lineStart = lineAbsStart
			tailCache.lineEnd = lineAbsEndNoCR
			tailCache.hasTrimmedEnd = true
			tailCache.trimmedEndAbs = trimmedEndAbs
			tailCache.valid = false
			tailCache.validFromAbs = 0
			tailCache.lastFieldAbsStart = 0
			tailCache.emitted = false
			tailCache.emittedFromAbs = 0
			tailCache.invalidAtAbs = -1
			tailCache.trimScans++
			tailCache.trimBytesScanned += lineAbsEndNoCR - trimmedEndAbs
			sameLine = true
		}
	}
	if sliceAbsStart >= trimmedEndAbs {
		return -1, nil
	}
	slice := raw[sliceAbsStart:trimmedEndAbs]
	if isJSONContainerString(slice) {
		return -1, nil
	}
	bareRel = scanUnescapedQuoteOrEOL(slice)
	if bareRel >= len(slice) {
		return -1, nil
	}
	gapAbsStart := sliceAbsStart + bareRel + 1
	firstNS := gapAbsStart
	for firstNS < trimmedEndAbs && (raw[firstNS] == ' ' || raw[firstNS] == '\t') {
		firstNS++
	}
	if firstNS >= trimmedEndAbs || raw[firstNS] == '}' || raw[firstNS] == ',' || raw[firstNS] == ']' {
		return bareRel, nil
	}
	if !allowLogfmtTail || gapAbsStart >= trimmedEndAbs || (raw[gapAbsStart] != ' ' && raw[gapAbsStart] != '\t') {
		return -1, nil
	}
	if sameLine {
		if tailCache.invalidAtAbs == gapAbsStart {
			return -1, nil
		}
		if tailCache.valid && gapAbsStart >= tailCache.validFromAbs &&
			(!collectSuffixSpans || (tailCache.emitted && gapAbsStart >= tailCache.emittedFromAbs)) {
			if firstNS > tailCache.lastFieldAbsStart {
				return -1, nil
			}
			return bareRel, nil
		}
	}
	valid, lastFieldRel, suffixSpans := parseLogfmtTailAndCollectSpans(raw[lineAbsStart:trimmedEndAbs], gapAbsStart-lineAbsStart, lineAbsStart)
	if !valid {
		if tailCache != nil {
			tailCache.invalidAtAbs = gapAbsStart
		}
		return -1, nil
	}
	newValidFrom := gapAbsStart
	newLastField := lineAbsStart + lastFieldRel
	prevEmitted := false
	prevEmittedFrom := 0
	prevInvalid := -1
	if sameLine {
		prevEmitted = tailCache.emitted
		prevEmittedFrom = tailCache.emittedFromAbs
		prevInvalid = tailCache.invalidAtAbs
		if tailCache.valid {
			if tailCache.validFromAbs < newValidFrom {
				newValidFrom = tailCache.validFromAbs
			}
			if tailCache.lastFieldAbsStart > newLastField {
				newLastField = tailCache.lastFieldAbsStart
			}
		}
	}
	newEmitted := prevEmitted
	newEmittedFrom := prevEmittedFrom
	if collectSuffixSpans {
		newEmitted = true
		if !prevEmitted {
			extraSpans = suffixSpans
			newEmittedFrom = gapAbsStart
		} else if gapAbsStart < prevEmittedFrom {
			for _, sp := range suffixSpans {
				if sp.start < prevEmittedFrom {
					extraSpans = append(extraSpans, sp)
				}
			}
			newEmittedFrom = gapAbsStart
		}
	}
	if tailCache != nil {
		tailCache.lineStart = lineAbsStart
		tailCache.lineEnd = lineAbsEndNoCR
		tailCache.hasTrimmedEnd = true
		tailCache.trimmedEndAbs = trimmedEndAbs
		tailCache.valid = true
		tailCache.validFromAbs = newValidFrom
		tailCache.lastFieldAbsStart = newLastField
		tailCache.emitted = newEmitted
		tailCache.emittedFromAbs = newEmittedFrom
		tailCache.invalidAtAbs = prevInvalid
	}
	return bareRel, extraSpans
}

func findEscapedQuoteOuterCloseFallback(line string, allowLogfmtTail bool) int {
	trimmedEnd := len(strings.TrimRight(line, "\r"))
	bareRel, _ := findEscapedQuoteOuterCloseWithTailCache(line, 0, trimmedEnd, 0, allowLogfmtTail, false, nil)
	return bareRel
}

func collectQuotedDiagSpansWithOpenState(raw string, prefixRe *regexp.Regexp, escapedJSON, unclosedFallback bool) ([]diagSpan, int) {
	return collectQuotedDiagSpansWithEntryKnownState(raw, prefixRe, escapedJSON, unclosedFallback, false, true, true)
}

func collectQuotedDiagSpansWithEntryKnownState(raw string, prefixRe *regexp.Regexp, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart bool) ([]diagSpan, int) {
	tailCache := logfmtTailLineCache{lineStart: -1, invalidAtAbs: -1}
	return collectQuotedDiagSpansWithEntryKnownStateWithCache(raw, prefixRe, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart, &tailCache)
}

func collectQuotedDiagSpansWithEntryKnownStateWithCache(raw string, prefixRe *regexp.Regexp, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart bool, tailCache *logfmtTailLineCache) ([]diagSpan, int) {
	if atLineStart && nextLineStartsStructuredRecord(raw, 0) {
		entryInLogfmtQuoted = false
		entryInLogfmtKnown = true
	}
	var spans []diagSpan
	trailingOpenStart := -1
	cachedNL := -2
	lineStart := 0
	logfmtSc := logfmtPrefixScanner{
		pos:      0,
		inQuoted: entryInLogfmtKnown && entryInLogfmtQuoted,
		unknown:  !entryInLogfmtKnown,
	}
	checkLogfmtTail := func(valStart int) bool {
		if !escapedJSON {
			return false
		}
		if valStart < logfmtSc.pos {
			logfmtSc = logfmtPrefixScanner{
				pos:      0,
				inQuoted: entryInLogfmtKnown && entryInLogfmtQuoted,
				unknown:  !entryInLogfmtKnown,
			}
		}
		return logfmtSc.advanceTo(raw, valStart)
	}
	for cursor := 0; cursor < len(raw); {
		m := prefixRe.FindStringSubmatchIndex(raw[cursor:])
		if m == nil {
			break
		}
		valStart := cursor + m[1]
		if cachedNL == -2 {
			if nl := strings.LastIndexByte(raw[:valStart], '\n'); nl >= 0 {
				lineStart = nl + 1
			} else {
				lineStart = 0
			}
		} else if cachedNL >= 0 && valStart > cachedNL {
			startSearch := cachedNL + 1
			if nl := strings.LastIndexByte(raw[startSearch:valStart], '\n'); nl >= 0 {
				lineStart = startSearch + nl + 1
			} else {
				lineStart = startSearch
			}
		}
		if cachedNL != -1 && (cachedNL == -2 || cachedNL < valStart) {
			if rel := strings.IndexByte(raw[valStart:], '\n'); rel >= 0 {
				cachedNL = valStart + rel
			} else {
				cachedNL = -1
			}
		}
		line1NL := -1
		line1End := len(raw)
		if cachedNL >= 0 {
			line1NL = cachedNL - valStart
			line1End = cachedNL
		}
		line1EndNoCR := line1End
		if line1EndNoCR > lineStart && raw[line1EndNoCR-1] == '\r' {
			line1EndNoCR--
		}
		seg1 := raw[min(valStart, line1EndNoCR):line1EndNoCR]

		closedOnLine := false
		stoppedAtBareQuote := false
		allowLogfmtTail := false
		if escapedJSON {
			if endRel := findClosingJSONEscapedQuote(seg1); endRel >= 0 {
				if endRel > 0 {
					spans = append(spans, diagSpan{start: valStart, end: valStart + endRel, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				cursor = valStart + endRel + 2
				closedOnLine = true
			} else {
				allowLogfmtTail = checkLogfmtTail(valStart)
				if bareRel, suffixSpans := findEscapedQuoteOuterCloseWithTailCache(raw, lineStart, line1EndNoCR, min(valStart, line1EndNoCR), allowLogfmtTail, unclosedFallback, tailCache); bareRel >= 0 {
					stoppedAtBareQuote = true
					if unclosedFallback {
						if bareRel > 0 {
							spans = append(spans, diagSpan{start: valStart, end: valStart + bareRel, kind: diagSpanCred, repl: "[REDACTED]"})
						}
						if len(suffixSpans) > 0 {
							spans = append(spans, suffixSpans...)
						}
						cursor = max(valStart+1, valStart+bareRel)
					} else {
						cursor = valStart
					}
				}
			}
		} else {
			if endRel := findClosingDoubleQuoteOnLine(seg1); endRel >= 0 {
				if endRel > 0 {
					spans = append(spans, diagSpan{start: valStart, end: valStart + endRel, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				cursor = valStart + endRel + 1
				closedOnLine = true
			}
		}
		if closedOnLine || stoppedAtBareQuote {
			continue
		}

		// Line 1 reached EOL without closing; bridge continuation lines unless a fresh structured record begins.
		lastSegEnd := min(valStart, line1EndNoCR) + len(seg1)
		if line1NL < 0 {
			if unclosedFallback {
				if lastSegEnd > valStart {
					spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				trailingOpenStart = valStart
				cursor = max(valStart+1, lastSegEnd)
			} else {
				cursor = valStart
			}
			continue
		}

		resolved := false
		nextCursor := valStart
		for pos := line1End + 1; pos < len(raw); {
			nextNL := strings.IndexByte(raw[pos:], '\n')
			nextLineEnd := len(raw)
			if nextNL >= 0 {
				nextLineEnd = pos + nextNL
			}
			nextLineEndNoCR := nextLineEnd
			if nextLineEndNoCR > pos && raw[nextLineEndNoCR-1] == '\r' {
				nextLineEndNoCR--
			}
			nextLine := raw[pos:nextLineEndNoCR]
			if isFreshDiagStructuredRecordLine(nextLine) {
				if unclosedFallback {
					if lastSegEnd > valStart {
						spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
					}
					nextCursor = max(valStart+1, pos)
				} else {
					nextCursor = max(valStart+1, pos)
				}
				resolved = true
				break
			}
			if escapedJSON {
				if endRel := findClosingJSONEscapedQuote(nextLine); endRel >= 0 {
					if pos+endRel > valStart {
						spans = append(spans, diagSpan{start: valStart, end: pos + endRel, kind: diagSpanCred, repl: "[REDACTED]"})
					}
					if startsWithQuotedDiagSecretPrefix(nextLine[endRel:], true) {
						nextCursor = pos + endRel
					} else {
						nextCursor = pos + endRel + 2
					}
					resolved = true
					break
				}
				if bareRel, suffixSpans := findEscapedQuoteOuterCloseWithTailCache(raw, pos, nextLineEndNoCR, pos, allowLogfmtTail, unclosedFallback, tailCache); bareRel >= 0 {
					if unclosedFallback {
						if pos+bareRel > valStart {
							spans = append(spans, diagSpan{start: valStart, end: pos + bareRel, kind: diagSpanCred, repl: "[REDACTED]"})
						}
						if len(suffixSpans) > 0 {
							spans = append(spans, suffixSpans...)
						}
						nextCursor = max(valStart+1, pos+bareRel)
					} else {
						nextCursor = pos + bareRel
					}
					resolved = true
					break
				}
			} else if endRel := findClosingDoubleQuoteOnLine(nextLine); endRel >= 0 {
				if pos+endRel > valStart {
					spans = append(spans, diagSpan{start: valStart, end: pos + endRel, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				if startsWithQuotedDiagSecretPrefix(nextLine[endRel:], false) {
					nextCursor = pos + endRel
				} else {
					nextCursor = pos + endRel + 1
				}
				resolved = true
				break
			}
			lastSegEnd = pos + len(nextLine)
			if nextNL < 0 {
				break
			}
			pos = nextLineEnd + 1
		}
		if resolved {
			cursor = nextCursor
			continue
		}
		if unclosedFallback {
			if lastSegEnd > valStart {
				spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			cursor = max(valStart+1, lastSegEnd)
			continue
		}
		cursor = valStart
	}
	return spans, trailingOpenStart
}

func collectStructuralCredentialSpans(raw string, includePEMRegex bool) []diagSpan {
	spans, _ := collectStructuralCredentialSpansWithOpenState(raw, includePEMRegex)
	return spans
}

func appendNonQuotedStructuralSpans(spans []diagSpan, raw string, includePEMRegex bool) []diagSpan {
	addCred := func(start, end int) {
		if end > start {
			spans = append(spans, diagSpan{
				start: start,
				end:   end,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
	}
	if includePEMRegex && strings.Contains(raw, "-----BEGIN ") {
		for _, loc := range reDiagPEMBlock.FindAllStringIndex(raw, -1) {
			addCred(loc[0], loc[1])
		}
		for _, loc := range reDiagPEMPrefix.FindAllStringIndex(raw, -1) {
			addCred(loc[0], loc[1])
		}
	}
	spans = append(spans, collectBearerTokenSpans(raw)...)
	if strings.IndexByte(raw, 'c') < 0 && strings.IndexByte(raw, 'C') < 0 &&
		strings.IndexByte(raw, '=') < 0 && !strings.Contains(raw, "open {") {
		return spans
	}
	offset := 0
	for {
		nl := strings.IndexByte(raw[offset:], '\n')
		if nl < 0 {
			spans = append(spans, collectCollectorPathErrorSpansInLine(raw[offset:], offset)...)
			break
		}
		spans = append(spans, collectCollectorPathErrorSpansInLine(raw[offset:offset+nl], offset)...)
		offset += nl + 1
	}
	return spans
}

func appendQuotedCredentialPrefixSpansWithEntryState(spans []diagSpan, raw string, baseOffset int, entryInLogfmtQuoted, atLineStart bool) ([]diagSpan, diagOpenQuoteKind) {
	return appendQuotedCredentialPrefixSpansWithEntryKnownState(spans, raw, baseOffset, entryInLogfmtQuoted, true, atLineStart)
}

func appendQuotedCredentialPrefixSpansWithEntryKnownState(spans []diagSpan, raw string, baseOffset int, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart bool) ([]diagSpan, diagOpenQuoteKind) {
	if strings.IndexByte(raw, '"') < 0 {
		return spans, diagOpenQuoteNone
	}
	if atLineStart && nextLineStartsStructuredRecord(raw, 0) {
		entryInLogfmtQuoted = false
		entryInLogfmtKnown = true
	}
	bestOpenStart := -1
	trailingQuote := diagOpenQuoteNone
	tailCache := logfmtTailLineCache{lineStart: -1, invalidAtAbs: -1}
	appendQuoted := func(prefixRe *regexp.Regexp, escapedJSON, unclosedFallback bool) {
		qSpans, openStart := collectQuotedDiagSpansWithEntryKnownStateWithCache(raw, prefixRe, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart, &tailCache)
		for _, sp := range qSpans {
			spans = append(spans, diagSpan{
				start: sp.start + baseOffset,
				end:   sp.end + baseOffset,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
		if openStart >= 0 && (bestOpenStart < 0 || openStart < bestOpenStart) {
			bestOpenStart = openStart
			if escapedJSON {
				sc := logfmtPrefixScanner{pos: 0, inQuoted: entryInLogfmtKnown && entryInLogfmtQuoted, unknown: !entryInLogfmtKnown}
				if sc.advanceTo(raw, openStart) {
					trailingQuote = diagOpenQuoteEscapedLogfmt
				} else {
					trailingQuote = diagOpenQuoteEscaped
				}
			} else {
				trailingQuote = diagOpenQuotePlain
			}
		}
	}
	hasEscaped := strings.Contains(raw, `\"`)
	if strings.IndexByte(raw, ':') >= 0 {
		if hasEscaped {
			appendQuoted(reDiagJSONSecretEscapedPrefix, true, true)
		}
		appendQuoted(reDiagJSONSecretPlainPrefix, false, true)
	}
	if strings.Contains(raw, "type") {
		if hasEscaped {
			appendQuoted(reDiagUnsupportedTypeEscapedPrefix, true, true)
		}
		appendQuoted(reDiagUnsupportedTypePlainPrefix, false, true)
	}
	if strings.Contains(raw, "credentials") {
		if hasEscaped {
			appendQuoted(reDiagCredFileQuotedEscapedPrefix, true, true)
		}
		appendQuoted(reDiagCredFileQuotedPlainPrefix, false, false)
	}
	return spans, trailingQuote
}

func collectStructuralCredentialSpansWithOpenState(raw string, includePEMRegex bool) ([]diagSpan, diagOpenQuoteKind) {
	return collectStructuralCredentialSpansWithEntryState(raw, includePEMRegex, false)
}

func collectStructuralCredentialSpansWithEntryState(raw string, includePEMRegex, entryInLogfmtQuoted bool) ([]diagSpan, diagOpenQuoteKind) {
	if raw == "" {
		return nil, diagOpenQuoteNone
	}
	spans := appendNonQuotedStructuralSpans(nil, raw, includePEMRegex)
	return appendQuotedCredentialPrefixSpansWithEntryState(spans, raw, 0, entryInLogfmtQuoted, true)
}

func collectCollectorCredentialSpansWithEntryState(raw string, secrets []string, includePEMRegex, entryInLogfmtQuoted bool) ([]diagSpan, diagOpenQuoteKind) {
	if raw == "" {
		return nil, diagOpenQuoteNone
	}
	spans := collectLiteralSecretSpans(raw, secrets)
	structSpans, trailingQuote := collectStructuralCredentialSpansWithEntryState(raw, includePEMRegex, entryInLogfmtQuoted)
	spans = append(spans, structSpans...)
	return spans, trailingQuote
}

func applyDiagRedactionSpans(raw string, spans []diagSpan) string {
	out, _ := applyDiagRedactionSpansWithMappedPositions(raw, spans, nil)
	return out
}

func applyDiagRedactionSpansWithMappedPositions(raw string, spans []diagSpan, positions []int) (string, []int) {
	out, mapped, _, _ := applyDiagRedactionSpansWithMeta(raw, spans, positions, 0, nil, nil)
	return out, mapped
}

func applyDiagRedactionSpansWithTypedMappedPositions(raw string, spans []diagSpan, barriers []diagQuoteBarrier) (string, []diagQuoteBarrier) {
	out, mapped, _, _ := applyDiagRedactionSpansWithTypedMetaWithMinPos(raw, spans, barriers, 0, nil, nil, 0)
	return out, mapped
}

func applyDiagRedactionSpansWithMeta(
	raw string,
	spans []diagSpan,
	positions []int,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
) (string, []int, []diagRetainedLineMeta, []int) {
	var barriers []diagQuoteBarrier
	if len(positions) > 0 {
		barriers = make([]diagQuoteBarrier, len(positions))
		for i, p := range positions {
			barriers[i] = diagQuoteBarrier{pos: p}
		}
	}
	out, mappedBarriers, outMeta, outIdx := applyDiagRedactionSpansWithTypedMetaWithMinPos(raw, spans, barriers, segStart, meta, lineMetaIdx, 1)
	var mapped []int
	if len(mappedBarriers) > 0 {
		mapped = make([]int, len(mappedBarriers))
		for i, b := range mappedBarriers {
			mapped[i] = b.pos
		}
	}
	return out, mapped, outMeta, outIdx
}

func applyDiagRedactionSpansWithTypedMeta(
	raw string,
	spans []diagSpan,
	positions []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int) {
	return applyDiagRedactionSpansWithTypedMetaWithMinPos(raw, spans, positions, segStart, meta, lineMetaIdx, 1)
}

func mergeDiagRedactionSpans(spans []diagSpan) []diagSpan {
	if len(spans) == 0 {
		return nil
	}
	slices.SortFunc(spans, func(a, b diagSpan) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		if a.end != b.end {
			return cmp.Compare(b.end, a.end)
		}
		return cmp.Compare(b.kind, a.kind)
	})
	merged := make([]diagSpan, 0, len(spans))
	cur := spans[0]
	for _, next := range spans[1:] {
		if next.start < cur.end || (next.start == cur.end && cur.kind == diagSpanCred && next.kind == diagSpanCred && cur.repl == next.repl) {
			if next.end > cur.end {
				cur.end = next.end
			}
			if next.kind > cur.kind {
				cur.kind = next.kind
				cur.repl = next.repl
			}
			continue
		}
		merged = append(merged, cur)
		cur = next
	}
	return append(merged, cur)
}

func applyDiagRedactionSpansWithLeadPrefix(raw string, spans []diagSpan) (string, string, bool) {
	return applyDiagRedactionSpansWithAllowedLeadMarkers(raw, spans, false)
}

func applyDiagRedactionSpansWithLeadMarker(raw string, spans []diagSpan) (string, string, bool) {
	return applyDiagRedactionSpansWithAllowedLeadMarkers(raw, spans, true)
}

func applyDiagRedactionSpansWithAllowedLeadMarkers(raw string, spans []diagSpan, allowPEMMarker bool) (string, string, bool) {
	merged := mergeDiagRedactionSpans(spans)
	out, _, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(raw, merged, nil, 0, nil, nil, 0)
	isAllowedMarker := func(repl string) bool {
		return repl == "[REDACTED]" || (allowPEMMarker && repl == "[REDACTED_PRIVATE_KEY]")
	}
	if len(merged) > 0 && merged[0].start == 0 {
		if isAllowedMarker(merged[0].repl) && merged[0].end <= len(raw) {
			return out, raw[:merged[0].end], true
		}
		return out, "", false
	}
	for _, marker := range []string{"[REDACTED]", "[REDACTED_PRIVATE_KEY]"} {
		if isAllowedMarker(marker) && strings.HasPrefix(raw, marker) && (len(merged) == 0 || merged[0].start >= len(marker)) {
			return out, raw[:len(marker)], true
		}
	}
	return out, "", false
}

func applyDiagRedactionSpansWithTypedMetaWithMinPos(
	raw string,
	spans []diagSpan,
	positions []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
	minPos int,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int) {
	return applyDiagRedactionMergedSpansWithTypedMeta(raw, mergeDiagRedactionSpans(spans), positions, segStart, meta, lineMetaIdx, minPos)
}

func applyDiagRedactionMergedSpansWithTypedMeta(
	raw string,
	merged []diagSpan,
	positions []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
	minPos int,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int) {
	if len(merged) == 0 {
		var mapped []diagQuoteBarrier
		if len(positions) > 0 {
			mapped = slices.Clone(positions)
		}
		var outMeta []diagRetainedLineMeta
		if len(meta) > 0 {
			outMeta = slices.Clone(meta)
		}
		var outIdx []int
		if len(lineMetaIdx) > 0 {
			outIdx = slices.Clone(lineMetaIdx)
		}
		return raw, mapped, outMeta, outIdx
	}

	var mapped []diagQuoteBarrier
	if len(positions) > 0 {
		mapped = make([]diagQuoteBarrier, 0, len(positions))
	}
	pIdx := 0
	var b strings.Builder
	b.Grow(len(raw))
	pos := 0
	appendMapped := func(val int, src diagQuoteBarrier) {
		if val >= minPos {
			nextBr := diagQuoteBarrier{
				pos:               val,
				enterLogfmtKnown:  src.enterLogfmtKnown,
				enterLogfmtQuoted: src.enterLogfmtQuoted,
				untypedInherit:    src.untypedInherit,
			}
			if len(mapped) == 0 || val > mapped[len(mapped)-1].pos {
				mapped = append(mapped, nextBr)
			} else if val == mapped[len(mapped)-1].pos {
				mapped[len(mapped)-1] = nextBr
			}
		}
	}

	hasMeta := len(meta) > 0
	var outMeta []diagRetainedLineMeta
	var remap []int
	var mappedStarts []int
	mIdx := 0
	cIdx := 0
	curNewStart := segStart
	inGroup := false
	groupFirstInPEM := false
	groupFirstPendQuote := diagOpenQuoteNone
	var groupMinID, groupMaxID int32
	if hasMeta {
		outMeta = make([]diagRetainedLineMeta, 0, len(meta))
		remap = make([]int, len(meta))
		mappedStarts = make([]int, len(meta))
	}
	emitMeta := func(endAbs int, tailIdx int) {
		tail := meta[tailIdx]
		firstInPEM := tail.inPEM
		firstPend := tail.pendQuote
		minID := tail.minID
		maxID := tail.maxID
		if inGroup {
			firstInPEM = groupFirstInPEM
			firstPend = groupFirstPendQuote
			if groupMinID > 0 && (minID == 0 || groupMinID < minID) {
				minID = groupMinID
			}
			if groupMaxID > maxID {
				maxID = groupMaxID
			}
		}
		cPrefLen := min(max(0, mappedStarts[tailIdx]-(curNewStart-segStart)), max(0, endAbs-curNewStart))
		outMeta = append(outMeta, diagRetainedLineMeta{
			cleanStart:         int32(curNewStart),
			cleanEnd:           int32(endAbs),
			minID:              minID,
			maxID:              maxID,
			inPEM:              firstInPEM,
			pendQuote:          firstPend,
			exitQuote:          tail.exitQuote,
			collapsedPrefixLen: int32(cPrefLen),
		})
		remap[mIdx] = len(outMeta) - 1
		curNewStart = endAbs
		inGroup = false
		groupMinID = 0
		groupMaxID = 0
	}

	for _, sp := range merged {
		for pIdx < len(positions) && positions[pIdx].pos <= sp.start {
			if positions[pIdx].pos >= pos {
				appendMapped(b.Len()+(positions[pIdx].pos-pos), positions[pIdx])
			}
			pIdx++
		}
		for cIdx < len(meta) {
			oldRel := int(meta[cIdx].cleanStart) - segStart + int(meta[cIdx].collapsedPrefixLen)
			if oldRel > sp.start {
				break
			}
			mappedStarts[cIdx] = b.Len() + (oldRel - pos)
			cIdx++
		}
		for hasMeta && mIdx < len(meta) {
			oldEnd := int(meta[mIdx].cleanEnd) - segStart
			if oldEnd > sp.start {
				break
			}
			emitMeta(segStart+b.Len()+(oldEnd-pos), mIdx)
			mIdx++
		}
		if sp.start > pos {
			b.WriteString(raw[pos:sp.start])
		}
		spStartOut := b.Len()
		b.WriteString(sp.repl)
		pos = sp.end
		for pIdx < len(positions) && positions[pIdx].pos <= sp.end {
			appendMapped(b.Len(), positions[pIdx])
			pIdx++
		}
		for cIdx < len(meta) {
			oldRel := int(meta[cIdx].cleanStart) - segStart + int(meta[cIdx].collapsedPrefixLen)
			if oldRel >= sp.end {
				break
			}
			mappedStarts[cIdx] = spStartOut
			cIdx++
		}
		for hasMeta && mIdx < len(meta) {
			oldEnd := int(meta[mIdx].cleanEnd) - segStart
			if oldEnd > sp.end {
				break
			}
			if !inGroup {
				inGroup = true
				groupFirstInPEM = meta[mIdx].inPEM
				groupFirstPendQuote = meta[mIdx].pendQuote
				groupMinID = meta[mIdx].minID
				groupMaxID = meta[mIdx].maxID
			} else {
				if meta[mIdx].minID > 0 && (groupMinID == 0 || meta[mIdx].minID < groupMinID) {
					groupMinID = meta[mIdx].minID
				}
				if meta[mIdx].maxID > groupMaxID {
					groupMaxID = meta[mIdx].maxID
				}
			}
			remap[mIdx] = len(outMeta)
			mIdx++
		}
	}
	for pIdx < len(positions) {
		if positions[pIdx].pos >= pos {
			appendMapped(b.Len()+(positions[pIdx].pos-pos), positions[pIdx])
		}
		pIdx++
	}
	for cIdx < len(meta) {
		oldRel := int(meta[cIdx].cleanStart) - segStart + int(meta[cIdx].collapsedPrefixLen)
		mappedStarts[cIdx] = b.Len() + (oldRel - pos)
		cIdx++
	}
	for hasMeta && mIdx < len(meta) {
		oldEnd := int(meta[mIdx].cleanEnd) - segStart
		emitMeta(segStart+b.Len()+(oldEnd-pos), mIdx)
		mIdx++
	}
	if pos < len(raw) {
		b.WriteString(raw[pos:])
	}
	outStr := b.String()
	var outIdx []int
	if hasMeta {
		if inGroup {
			if segStart+len(outStr) > curNewStart {
				mIdx = len(meta) - 1
				emitMeta(segStart+len(outStr), len(meta)-1)
			} else if len(outMeta) > 0 {
				prev := &outMeta[len(outMeta)-1]
				if groupMinID > 0 && (prev.minID == 0 || groupMinID < prev.minID) {
					prev.minID = groupMinID
				}
				if groupMaxID > prev.maxID {
					prev.maxID = groupMaxID
				}
				for k := range remap {
					if remap[k] >= len(outMeta) {
						remap[k] = len(outMeta) - 1
					}
				}
			}
		}
		if len(lineMetaIdx) > 0 {
			outIdx = make([]int, len(lineMetaIdx))
			for k, oldM := range lineMetaIdx {
				if oldM >= 0 && oldM < len(remap) && remap[oldM] >= 0 && remap[oldM] < len(outMeta) {
					outIdx[k] = remap[oldM]
				} else {
					outIdx[k] = -1
				}
			}
		}
	}
	return outStr, mapped, outMeta, outIdx
}

func collectSegmentSpansWithQuoteBarriers(seg string, quoteBarriers []int, entryInLogfmtQuoted bool, secrets, redactedExporterForms []string) []diagSpan {
	if len(quoteBarriers) == 0 {
		return collectSegmentSpansWithTypedQuoteBarriers(seg, nil, entryInLogfmtQuoted, secrets, redactedExporterForms)
	}
	barriers := make([]diagQuoteBarrier, len(quoteBarriers))
	for i, br := range quoteBarriers {
		barriers[i] = diagQuoteBarrier{pos: br, untypedInherit: true}
	}
	return collectSegmentSpansWithTypedQuoteBarriers(seg, barriers, entryInLogfmtQuoted, secrets, redactedExporterForms)
}

func collectSegmentSpansWithTypedQuoteBarriers(seg string, quoteBarriers []diagQuoteBarrier, entryInLogfmtQuoted bool, secrets, redactedExporterForms []string) []diagSpan {
	spans := collectLiteralSecretSpans(seg, secrets)
	spans = append(spans, collectExporterIDSpans(seg, redactedExporterForms)...)
	spans = appendNonQuotedStructuralSpans(spans, seg, true)
	if len(quoteBarriers) == 0 {
		spans, _ = appendQuotedCredentialPrefixSpansWithEntryState(spans, seg, 0, entryInLogfmtQuoted, true)
		return spans
	}
	nextSubInLogfmt := func(sub string, subEntryLogfmt, subEntryKnown, atLineStart bool) (bool, bool) {
		if sub == "" {
			return subEntryLogfmt, subEntryKnown
		}
		if atLineStart && nextLineStartsStructuredRecord(sub, 0) {
			subEntryLogfmt = false
			subEntryKnown = true
		}
		sc := logfmtPrefixScanner{
			pos:      0,
			inQuoted: subEntryKnown && subEntryLogfmt,
			unknown:  !subEntryKnown,
		}
		quoted := sc.advanceTo(sub, len(sub))
		return quoted, !sc.unknown
	}
	subStart := 0
	subInLogfmt := entryInLogfmtQuoted && !nextLineStartsStructuredRecord(seg, 0)
	subLogfmtKnown := true
	for _, br := range quoteBarriers {
		if br.pos == 0 && subStart == 0 {
			switch {
			case br.enterLogfmtKnown:
				subInLogfmt = br.enterLogfmtQuoted && !nextLineStartsStructuredRecord(seg, 0)
				subLogfmtKnown = true
			case !br.untypedInherit:
				subInLogfmt = false
				subLogfmtKnown = false
			}
			continue
		}
		if br.pos > subStart && br.pos < len(seg) {
			sub := seg[subStart:br.pos]
			atLineStart := subStart == 0 || seg[subStart-1] == '\n'
			spans, _ = appendQuotedCredentialPrefixSpansWithEntryKnownState(spans, sub, subStart, subInLogfmt, subLogfmtKnown, atLineStart)
			switch {
			case br.enterLogfmtKnown:
				subInLogfmt = br.enterLogfmtQuoted
				subLogfmtKnown = true
			case br.untypedInherit:
				subInLogfmt, subLogfmtKnown = nextSubInLogfmt(sub, subInLogfmt, subLogfmtKnown, atLineStart)
			default:
				subInLogfmt = false
				subLogfmtKnown = false
			}
			subStart = br.pos
		}
	}
	if subStart < len(seg) {
		atLineStart := subStart == 0 || seg[subStart-1] == '\n'
		spans, _ = appendQuotedCredentialPrefixSpansWithEntryKnownState(spans, seg[subStart:], subStart, subInLogfmt, subLogfmtKnown, atLineStart)
	}
	return spans
}

func sanitizeCollectorDiagnosticsWithExporterID(raw string, secrets, redactedExporterForms []string) string {
	return sanitizeCollectorDiagnosticsWithExporterIDAndEntryState(raw, secrets, redactedExporterForms, false)
}

func sanitizeCollectorDiagnosticsWithExporterIDAndEntryState(raw string, secrets, redactedExporterForms []string, entryInLogfmtQuoted bool) string {
	spans, _ := collectCollectorCredentialSpansWithEntryState(raw, secrets, true, entryInLogfmtQuoted)
	spans = append(spans, collectExporterIDSpans(raw, redactedExporterForms)...)
	return applyDiagRedactionSpans(raw, spans)
}

func sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(seg string, quoteBarriers []diagQuoteBarrier, entryInLogfmtQuoted bool, secrets, redactedExporterForms []string) (string, []diagQuoteBarrier) {
	if len(quoteBarriers) == 0 {
		return sanitizeCollectorDiagnosticsWithExporterIDAndEntryState(seg, secrets, redactedExporterForms, entryInLogfmtQuoted), nil
	}
	spans := collectSegmentSpansWithTypedQuoteBarriers(seg, quoteBarriers, entryInLogfmtQuoted, secrets, redactedExporterForms)
	return applyDiagRedactionSpansWithTypedMappedPositions(seg, spans, quoteBarriers)
}

func sanitizeRetainedSegmentWithTypedQuoteBarriersAndMeta(
	seg string,
	quoteBarriers []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
	entryInLogfmtQuoted bool,
	secrets, redactedExporterForms []string,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int) {
	spans := collectSegmentSpansWithTypedQuoteBarriers(seg, quoteBarriers, entryInLogfmtQuoted, secrets, redactedExporterForms)
	out, mappedBarriers, outMeta, outIdx := applyDiagRedactionSpansWithTypedMeta(seg, spans, quoteBarriers, segStart, meta, lineMetaIdx)
	if len(quoteBarriers) == 0 {
		mappedBarriers = nil
	}
	return out, mappedBarriers, outMeta, outIdx
}

type collectorPreparedBatch struct {
	tracesReq   ptraceotlp.ExportRequest
	logsReq     plogotlp.ExportRequest
	metricsReq  pmetricotlp.ExportRequest
	sourceBytes int64
	otlpBytes   int64
	recordCount int64
}

func reserveLoopbackAddr(ctx context.Context) (net.Listener, string, error) {
	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", fmt.Errorf("reserving loopback TCP port: %w", err)
	}
	return lis, lis.Addr().String(), nil
}

func ensureInlineYAMLSubmap(parent map[string]any, key, pathDesc string) (map[string]any, error) {
	raw, exists := parent[key]
	if !exists || raw == nil {
		created := make(map[string]any)
		parent[key] = created
		return created, nil
	}
	if existing, ok := raw.(map[string]any); ok {
		if existing == nil {
			created := make(map[string]any)
			parent[key] = created
			return created, nil
		}
		return existing, nil
	}
	return nil, fmt.Errorf("collector config %s must be an inline YAML map rather than a non-map or external reference (got %T)", pathDesc, raw)
}

func optionalInlineYAMLSubmap(parent map[string]any, key, pathDesc string) (map[string]any, error) {
	raw, exists := parent[key]
	if !exists || raw == nil {
		return nil, nil
	}
	existing, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("collector config %s must be an inline YAML map rather than a non-map or external reference (got %T)", pathDesc, raw)
	}
	return existing, nil
}

func parseYAMLNonNegativeInt(raw any) (int, error) {
	switch v := raw.(type) {
	case int:
		if v < 0 {
			return 0, fmt.Errorf("must be >= 0, got %d", v)
		}
		return v, nil
	case int64:
		if v < 0 || v > int64(math.MaxInt) {
			return 0, fmt.Errorf("must be in [0, %d], got %d", math.MaxInt, v)
		}
		return int(v), nil
	case uint64:
		if v > uint64(math.MaxInt) {
			return 0, fmt.Errorf("exceeds max int: %d", v)
		}
		return int(v), nil
	default:
		return 0, fmt.Errorf("expected integer, got %T", raw)
	}
}

func isValidEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func collectorEnvLookup(maxProcs int) func(string) (string, bool) {
	return func(key string) (string, bool) {
		if maxProcs > 0 && (key == "GOMAXPROCS" || (runtime.GOOS == "windows" && strings.EqualFold(key, "GOMAXPROCS"))) {
			return strconv.Itoa(maxProcs), true
		}
		return os.LookupEnv(key)
	}
}

// hasUnescapedConfmapInterpolation reports whether s contains an unescaped
// confmap "${..." opening delimiter (an odd number of consecutive '$' before '{').
func hasUnescapedConfmapInterpolation(s string) bool {
	dollarRun := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '$':
			dollarRun++
		case '{':
			if dollarRun%2 == 1 {
				return true
			}
			dollarRun = 0
		default:
			dollarRun = 0
		}
	}
	return false
}

func resolveCollectorEnvStringWithLookup(raw string, lookupEnv func(string) (string, bool)) (string, error) {
	return resolveCollectorEnvStringWithOptions(raw, lookupEnv, false)
}

func resolveCollectorEnvStringWithOptions(raw string, lookupEnv func(string) (string, bool), redactValues bool) (string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	return expandCollectorEnvSegment(raw, lookupEnv, redactValues, 0, nil)
}

func findMatchingConfmapCloseBrace(s string, contentStart int) int {
	depth := 1
	for i := contentStart; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '$' {
				i++
				continue
			}
			if s[i+1] == '{' {
				depth++
				i++
				continue
			}
		}
		if s[i] == '}' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func expandCollectorEnvSegment(
	raw string,
	lookupEnv func(string) (string, bool),
	redactValues bool,
	depth int,
	activeVars []string,
) (string, error) {
	if depth > maxCollectorEnvExpansionDepth {
		if redactValues {
			return "", errors.New("too many recursive expansions")
		}
		return "", fmt.Errorf("too many recursive expansions in %q", raw)
	}
	if !strings.Contains(raw, "$") {
		return raw, nil
	}
	var out strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] != '$' {
			out.WriteByte(raw[i])
			i++
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '$' {
			out.WriteByte('$')
			i += 2
			continue
		}
		if i+1 >= len(raw) || raw[i+1] != '{' {
			out.WriteByte('$')
			i++
			continue
		}
		closeIdx := findMatchingConfmapCloseBrace(raw, i+2)
		if closeIdx < 0 {
			if redactValues {
				return "", errors.New("unclosed ${...} reference")
			}
			return "", fmt.Errorf("unclosed ${...} reference in %q", raw)
		}
		expr := raw[i+2 : closeIdx]
		token := "${" + expr + "}"
		varName, defaultVal, hasDefault, parseErr := parseCollectorEnvExpr(expr, token, raw, redactValues)
		if parseErr != nil {
			return "", parseErr
		}
		if slices.Contains(activeVars, varName) {
			if redactValues {
				return "", errors.New("too many recursive expansions")
			}
			return "", fmt.Errorf("too many recursive expansions in %q (cycle at %q)", token, varName)
		}
		val, ok := lookupEnv(varName)
		if hasDefault && ok && strings.Contains(defaultVal, "${") {
			if _, err := expandCollectorEnvSegment(defaultVal, lookupEnv, redactValues, depth+1, activeVars); err != nil {
				return "", err
			}
		}
		if hasDefault && !ok {
			expandedDefault, err := expandCollectorEnvSegment(defaultVal, lookupEnv, redactValues, depth+1, activeVars)
			if err != nil {
				return "", err
			}
			out.WriteString(expandedDefault)
		} else if ok {
			nextActive := make([]string, len(activeVars)+1)
			copy(nextActive, activeVars)
			nextActive[len(activeVars)] = varName
			expandedVal, err := expandCollectorEnvSegment(val, lookupEnv, redactValues, depth+1, nextActive)
			if err != nil {
				return "", err
			}
			out.WriteString(expandedVal)
		}
		i = closeIdx + 1
	}
	return out.String(), nil
}

func parseCollectorEnvExpr(expr, token, raw string, redactValues bool) (varName, defaultVal string, hasDefault bool, err error) {
	if expr == "" {
		if redactValues {
			return "", "", false, errors.New("empty ${} reference")
		}
		return "", "", false, fmt.Errorf("empty ${} reference in %q", raw)
	}
	beforeDefault, defaultVal, hasDefault := strings.Cut(expr, ":-")
	if strings.Contains(beforeDefault, "${") {
		if redactValues {
			return "", "", false, errors.New("nested ${ reference is not supported")
		}
		return "", "", false, fmt.Errorf("nested ${ reference in %q is not supported", raw)
	}
	var hasEnvScheme bool
	if colonIdx := strings.IndexByte(beforeDefault, ':'); colonIdx >= 0 {
		scheme := beforeDefault[:colonIdx]
		rest := beforeDefault[colonIdx+1:]
		if scheme == "" {
			if redactValues {
				return "", "", false, errors.New("empty provider scheme in ${...} reference")
			}
			return "", "", false, fmt.Errorf("empty provider scheme in %q", token)
		}
		if scheme != "env" {
			if redactValues {
				return "", "", false, errors.New("unsupported collector config provider in ${...} reference (only env is supported)")
			}
			return "", "", false, fmt.Errorf("unsupported collector config provider %q in %q (only env is supported)", scheme, token)
		}
		hasEnvScheme = true
		varName = rest
	} else {
		varName = beforeDefault
	}
	if hasDefault && !hasEnvScheme {
		if redactValues {
			return "", "", false, errors.New("default syntax :- requires explicit env: scheme")
		}
		return "", "", false, fmt.Errorf("default syntax :- requires explicit env: scheme in %q", token)
	}
	if varName == "" {
		if redactValues {
			return "", "", false, errors.New("empty environment variable name")
		}
		return "", "", false, fmt.Errorf("empty environment variable name in %q", token)
	}
	if strings.ContainsRune(varName, ':') {
		if redactValues {
			return "", "", false, errors.New("invalid ':' in environment variable name")
		}
		return "", "", false, fmt.Errorf("invalid ':' in environment variable name %q in %q", varName, token)
	}
	if !isValidEnvVarName(varName) {
		if redactValues {
			return "", "", false, errors.New("invalid environment variable name")
		}
		return "", "", false, fmt.Errorf("invalid environment variable name %q in %q", varName, token)
	}
	return varName, defaultVal, hasDefault, nil
}

func escapeCollectorConfmapDollars(s string) string {
	if !strings.ContainsRune(s, '$') {
		return s
	}
	return strings.ReplaceAll(s, "$", "$$")
}

func validateRedactedValuePatternCombination(patterns []string, exporterPath string) error {
	if len(patterns) == 0 {
		return nil
	}
	parts := make([]string, 0, len(patterns))
	for _, p := range patterns {
		parts = append(parts, "(?:"+p+")")
	}
	if _, err := regexp.Compile(strings.Join(parts, "|")); err != nil {
		return fmt.Errorf("%s.redaction.blocked_value_patterns: patterns cannot be combined into a valid regular expression", exporterPath)
	}
	return nil
}

func describeYAMLValueKind(raw any) string {
	switch raw.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case int, int64, uint64, float64:
		return "number"
	case []any, []string:
		return "sequence"
	case map[string]any, map[any]any:
		return "map"
	default:
		return fmt.Sprintf("%T", raw)
	}
}

const (
	collectorInlineConfmapScheme = "tbinline"
	collectorEnvConfmapScheme    = "env"
)

type redactedConfmapError struct {
	msg string
}

func (e redactedConfmapError) Error() string {
	return e.msg
}

type inlineConfmapProvider struct {
	scheme string
	uri    string
	data   map[string]any
	used   bool
}

func (p *inlineConfmapProvider) Retrieve(_ context.Context, uri string, _ confmap.WatcherFunc) (*confmap.Retrieved, error) {
	if p.used || uri != p.uri {
		return nil, redactedConfmapError{msg: "unexpected inline configuration retrieval"}
	}
	p.used = true
	return confmap.NewRetrieved(p.data)
}

func (p *inlineConfmapProvider) Scheme() string {
	return p.scheme
}

func (*inlineConfmapProvider) Shutdown(context.Context) error {
	return nil
}

type lookupEnvConfmapProvider struct {
	lookupEnv func(string) (string, bool)
}

func (*lookupEnvConfmapProvider) Scheme() string {
	return collectorEnvConfmapScheme
}

func (*lookupEnvConfmapProvider) Shutdown(context.Context) error {
	return nil
}

func isBlankOrYAMLCommentLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return trimmed == "" || strings.HasPrefix(trimmed, "#")
}

func isYAMLDocStartLine(line string) bool {
	return line == "---" || strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "---\t")
}

func isYAMLDocEndLine(line string) bool {
	if line == "..." {
		return true
	}
	if !strings.HasPrefix(line, "...") {
		return false
	}
	rest := line[3:]
	if rest[0] != ' ' && rest[0] != '\t' {
		return false
	}
	return isBlankOrYAMLCommentLine(rest)
}

func isYAMLDirectiveLine(line string) bool {
	return strings.HasPrefix(line, "%YAML ") ||
		strings.HasPrefix(line, "%YAML\t") ||
		strings.HasPrefix(line, "%TAG ") ||
		strings.HasPrefix(line, "%TAG\t")
}

type yamlLineWithOffset struct {
	startByte int
	text      string
}

func splitYAMLLinesWithOffsets(val string) []yamlLineWithOffset {
	var lines []yamlLineWithOffset
	lineStart := 0
	var cur strings.Builder
	for i := 0; i < len(val); {
		b := val[i]
		if b == '\r' {
			lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
			cur.Reset()
			i++
			if i < len(val) && val[i] == '\n' {
				i++
			}
			lineStart = i
			continue
		}
		if b == '\n' {
			lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
			cur.Reset()
			i++
			lineStart = i
			continue
		}
		// Unicode line breaks accepted by YAML 1.2: NEL (U+0085), LS (U+2028), PS (U+2029).
		if strings.HasPrefix(val[i:], "\u0085") {
			lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
			cur.Reset()
			i += len("\u0085")
			lineStart = i
			continue
		}
		if strings.HasPrefix(val[i:], "\u2028") || strings.HasPrefix(val[i:], "\u2029") {
			lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
			cur.Reset()
			i += len("\u2028")
			lineStart = i
			continue
		}
		cur.WriteByte(b)
		i++
	}
	lines = append(lines, yamlLineWithOffset{startByte: lineStart, text: cur.String()})
	return lines
}

func inspectEnvYAMLDocMarkersWithEndOffset(val string) (multiDoc bool, validDocEndTriviaOnly bool, docEndStartByte int, seenContentBeforeEnd bool) {
	lines := splitYAMLLinesWithOffsets(val)

	docStartCount := 0
	seenContent := false
	sawDocEnd := false
	docEndStartByte = -1
	for i, entry := range lines {
		line := entry.text
		// Strip optional UTF-8 BOM only at stream start or directly before a
		// YAML document boundary marker ("---" or "...").
		if i == 0 {
			line = strings.TrimPrefix(line, "\uFEFF")
		} else if trimmed, hasBOM := strings.CutPrefix(line, "\uFEFF"); hasBOM && (isYAMLDocStartLine(trimmed) || isYAMLDocEndLine(trimmed)) {
			line = trimmed
		}
		if sawDocEnd {
			// After explicit document end ("..."), allow leading horizontal
			// whitespace and repeated UTF-8 BOMs before a trailing comment or blank line.
			trimmed := strings.TrimLeft(line, " \t\uFEFF")
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				return true, false, -1, seenContent
			}
			continue
		}
		if isYAMLDocStartLine(line) {
			docStartCount++
			if docStartCount > 1 || seenContent {
				return true, false, -1, seenContent
			}
			if !isBlankOrYAMLCommentLine(strings.TrimPrefix(line, "---")) {
				seenContent = true
			}
			continue
		}
		if isYAMLDocEndLine(line) {
			sawDocEnd = true
			docEndStartByte = entry.startByte
			seenContentBeforeEnd = seenContent
			continue
		}
		if isBlankOrYAMLCommentLine(line) {
			continue
		}
		if docStartCount == 0 && !seenContent && isYAMLDirectiveLine(line) {
			continue
		}
		seenContent = true
	}
	return false, sawDocEnd, docEndStartByte, seenContentBeforeEnd
}

func inspectEnvYAMLDocMarkers(val string) (multiDoc bool, validDocEndTriviaOnly bool) {
	multiDoc, validDocEndTriviaOnly, _, _ = inspectEnvYAMLDocMarkersWithEndOffset(val)
	return multiDoc, validDocEndTriviaOnly
}

func hasMultiDocumentYAMLMarkers(val string) bool {
	multiDoc, _ := inspectEnvYAMLDocMarkers(val)
	return multiDoc
}

func validateSingleDocEnvYAML(val string) error {
	dec := yaml.NewDecoder(strings.NewReader(val))
	var firstDoc any
	err1 := dec.Decode(&firstDoc)
	if err1 == nil {
		var extraDoc any
		if err2 := dec.Decode(&extraDoc); !errors.Is(err2, io.EOF) {
			if err2 == nil {
				return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
			}
			// Waive trailing decode errors only when a standalone explicit "..."
			// document-end marker actually closed the valid first document and is
			// followed exclusively by whitespace, BOMs, or YAML comments.
			multiDoc, validDocEndTriviaOnly, docEndStartByte, seenContentBeforeEnd := inspectEnvYAMLDocMarkersWithEndOffset(val)
			if multiDoc || !validDocEndTriviaOnly || docEndStartByte < 0 {
				return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
			}
			decBefore := yaml.NewDecoder(strings.NewReader(val[:docEndStartByte]))
			var preDoc any
			preErr1 := decBefore.Decode(&preDoc)
			if errors.Is(preErr1, io.EOF) && !seenContentBeforeEnd {
				return nil
			}
			if preErr1 != nil {
				return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
			}
			var preExtra any
			if preErr2 := decBefore.Decode(&preExtra); !errors.Is(preErr2, io.EOF) {
				return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
			}
		}
		return nil
	}
	if !errors.Is(err1, io.EOF) && hasMultiDocumentYAMLMarkers(val) {
		return redactedConfmapError{msg: "multi-document YAML in environment variable is not allowed"}
	}
	return nil
}

func (p *lookupEnvConfmapProvider) Retrieve(_ context.Context, uri string, _ confmap.WatcherFunc) (*confmap.Retrieved, error) {
	if !strings.HasPrefix(uri, collectorEnvConfmapScheme+":") {
		return nil, redactedConfmapError{msg: "unsupported collector config provider (only env is supported)"}
	}
	envVarName, defaultVal, hasDefault := strings.Cut(uri[len(collectorEnvConfmapScheme)+1:], ":-")
	if envVarName == "" {
		return nil, redactedConfmapError{msg: "empty environment variable name"}
	}
	if !isValidEnvVarName(envVarName) {
		return nil, redactedConfmapError{msg: "invalid environment variable name"}
	}
	val, exists := p.lookupEnv(envVarName)
	if !exists {
		if !hasDefault {
			return confmap.NewRetrievedFromYAML(nil)
		}
		if defaultVal == "" {
			return confmap.NewRetrieved("")
		}
		val = defaultVal
	}
	if err := validateSingleDocEnvYAML(val); err != nil {
		return nil, err
	}
	var envDoc any
	dec := yaml.NewDecoder(strings.NewReader(val))
	if decErr := dec.Decode(&envDoc); decErr == nil {
		if err := rejectCollidingYAMLMapKeys(envDoc, "environment variable YAML", false); err != nil {
			return nil, redactedConfmapError{msg: "ambiguous duplicate map keys in environment variable YAML"}
		}
	}
	ret, err := confmap.NewRetrievedFromYAML([]byte(val))
	if err != nil {
		return nil, redactedConfmapError{msg: "invalid environment variable YAML value"}
	}
	return ret, nil
}

const yamlDiagAnchoredPrefix = `^(?:yaml:[ \t]*)?(?:line[ \t]+(\d+):[ \t]*)?`

var (
	confmapDecodePatternIndexPattern    = regexp.MustCompile(`blocked_value_patterns\[(\d+)\]`)
	confmapURISchemeOpaquePattern       = regexp.MustCompile(`(?s:^([A-Za-z][A-Za-z0-9+.-]+):(.*)$)`)
	yamlErrorLinePrefixPattern          = regexp.MustCompile(`^(?:yaml:[ \t]*)?line[ \t]+(\d+):`)
	yamlInvalidMapKeyDiagPattern        = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `invalid map key:.*$`)
	yamlDuplicateMappingKeyDiagPattern  = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `mapping key "(?:[^"\\]|\\.)*" already defined at line[ \t]+(\d+)\s*$`)
	yamlBinaryInvalidBase64DiagPattern  = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `!!binary value contains invalid base64 data\s*$`)
	yamlMappingKeyAlreadyDefinedPattern = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `mapping key\b.*(?i:already defined)`)
	yamlCannotDecodeDiagPattern         = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `cannot decode\b`)
	yamlCannotUnmarshalDiagPattern      = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `cannot unmarshal\b`)
	yamlUnknownAnchorDiagPattern        = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `unknown anchor\b`)
	yamlAnchorCycleDiagPattern          = regexp.MustCompile(`(?s)` + yamlDiagAnchoredPrefix + `anchor\b.*\bcontains itself\b`)
)

// sanitizeCollectorYAMLDiagnostic sanitizes a single YAML parser diagnostic as a
// whole (without splitting on newlines) and rebuilds it strictly from fixed
// value-free reason strings plus validated line numbers, failing closed on any
// unrecognized diagnostic.
func sanitizeCollectorYAMLDiagnostic(diag string) string {
	linePrefix := ""
	if m := yamlErrorLinePrefixPattern.FindStringSubmatch(diag); len(m) == 2 {
		linePrefix = "line " + m[1] + ":"
	}
	withLinePrefix := func(reason string) string {
		if linePrefix != "" {
			return linePrefix + " " + reason
		}
		return reason
	}

	if yamlInvalidMapKeyDiagPattern.MatchString(diag) {
		return withLinePrefix("invalid mapping key")
	}
	if m := yamlDuplicateMappingKeyDiagPattern.FindStringSubmatch(diag); len(m) == 3 {
		reason := "mapping key already defined at line " + m[2]
		if m[1] != "" {
			return "line " + m[1] + ": " + reason
		}
		return reason
	}
	if yamlBinaryInvalidBase64DiagPattern.MatchString(diag) {
		return withLinePrefix("!!binary value contains invalid base64 data")
	}
	if yamlCannotDecodeDiagPattern.MatchString(diag) {
		return withLinePrefix("invalid YAML scalar value")
	}
	if yamlCannotUnmarshalDiagPattern.MatchString(diag) {
		return withLinePrefix("invalid YAML structure")
	}
	if yamlUnknownAnchorDiagPattern.MatchString(diag) {
		return withLinePrefix("unknown YAML anchor")
	}
	if yamlAnchorCycleDiagPattern.MatchString(diag) {
		return withLinePrefix("invalid YAML anchor reference")
	}
	if yamlMappingKeyAlreadyDefinedPattern.MatchString(diag) {
		return withLinePrefix("mapping key already defined")
	}
	return withLinePrefix("invalid YAML syntax")
}

func sanitizeCollectorYAMLParseError(err error) error {
	if err == nil {
		return nil
	}
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) {
		sanitized := make([]string, len(typeErr.Errors))
		for i, diag := range typeErr.Errors {
			sanitized[i] = sanitizeCollectorYAMLDiagnostic(diag)
		}
		return &yaml.TypeError{Errors: sanitized}
	}
	return errors.New(sanitizeCollectorYAMLDiagnostic(err.Error()))
}

func sanitizeCollectorConfmapError(err error) error {
	if err == nil {
		return nil
	}
	var redErr redactedConfmapError
	if errors.As(err, &redErr) {
		return errors.New(redErr.msg)
	}
	msg := err.Error()
	if strings.Contains(msg, "too many recursive expansions") {
		return errors.New("too many recursive expansions")
	}
	if strings.Contains(msg, "is not supported") || strings.Contains(msg, "unsupported scheme on URI") {
		return errors.New("unsupported collector config provider (only env is supported)")
	}
	if strings.Contains(msg, "contains unsupported characters ('$')") {
		return errors.New("collector config reference contains unsupported '$' character")
	}
	if strings.Contains(msg, "does not have unambiguous string representation") {
		return errors.New("embedded collector config reference must resolve to a string")
	}
	if strings.Contains(msg, "cannot be used as a Conf") || strings.Contains(msg, "unsupported type=") {
		return errors.New("resolved collector config value has an unsupported type")
	}
	return errors.New("invalid collector config reference")
}

// preEscapeExpandedValue mirrors confmap's internal.ExpandedValue in
// go.opentelemetry.io/collector/confmap@v1.71.0 before Resolver.Resolve invokes
// escapeDollarSigns (resolver.go), preserving YAML-decoded scalar escapes (such
// as \u0024\u0024 -> $$) and cross-substitution $$ pairs so unclosed, unescaped
// ${ references can be detected without false positives on $$ escapes.
type preEscapeExpandedValue struct {
	value    any
	original string
}

// preEscapeConfmapExpander mirrors the scalar/container expansion passes of
// go.opentelemetry.io/collector/confmap@v1.71.0 (expand.go: expandValueRecursively,
// expandValue, findURI, findAndExpandURI, expandURI) up to the point right before
// resolver.go's escapeDollarSigns rewrites "$$" to "$".
type preEscapeConfmapExpander struct {
	ctx      context.Context
	provider *lookupEnvConfmapProvider
	closers  []confmap.CloseFunc
}

func (e *preEscapeConfmapExpander) closeAll() {
	for _, fn := range e.closers {
		if fn != nil {
			_ = fn(e.ctx)
		}
	}
	e.closers = nil
}

func (e *preEscapeConfmapExpander) findURI(input string) string {
	closeIndex := strings.Index(input, "}")
	if closeIndex < 0 {
		return ""
	}
	remaining := input[closeIndex+1:]
	openIndex := strings.LastIndex(input[:closeIndex+1], "${")
	if openIndex < 0 {
		if !strings.Contains(remaining, "}") {
			return ""
		}
		return e.findURI(remaining)
	}

	index := openIndex - 1
	count := 0
	for index >= 0 && input[index] == '$' {
		count++
		index--
	}
	if count%2 == 1 {
		if !strings.Contains(remaining, "}") {
			return ""
		}
		return e.findURI(remaining)
	}
	return input[openIndex : closeIndex+1]
}

func (e *preEscapeConfmapExpander) expandURI(input string) (*confmap.Retrieved, error) {
	uri := input[2 : len(input)-1]
	if !strings.Contains(uri, ":") {
		uri = collectorEnvConfmapScheme + ":" + uri
	}
	m := confmapURISchemeOpaquePattern.FindStringSubmatch(uri)
	if len(m) != 3 {
		return nil, redactedConfmapError{msg: "invalid collector config reference"}
	}
	scheme, opaque := m[1], m[2]
	if strings.Contains(opaque, "$") {
		return nil, redactedConfmapError{msg: "collector config reference contains unsupported '$' character"}
	}
	if scheme != collectorEnvConfmapScheme {
		return nil, redactedConfmapError{msg: "unsupported collector config provider (only env is supported)"}
	}
	ret, err := e.provider.Retrieve(e.ctx, uri, nil)
	if err != nil {
		return nil, err
	}
	e.closers = append(e.closers, ret.Close)
	return ret, nil
}

func (e *preEscapeConfmapExpander) findAndExpandURI(input string) (any, bool, error) {
	uri := e.findURI(input)
	if uri == "" {
		return input, false, nil
	}
	if uri == input {
		ret, err := e.expandURI(input)
		if err != nil {
			return input, false, err
		}
		val, err := ret.AsRaw()
		if err != nil {
			return input, false, err
		}
		if asStr, err2 := ret.AsString(); err2 == nil {
			return preEscapeExpandedValue{
				value:    val,
				original: asStr,
			}, true, nil
		}
		return val, true, nil
	}
	expanded, err := e.expandURI(uri)
	if err != nil {
		return input, false, err
	}
	repl, err := expanded.AsString()
	if err != nil {
		return input, false, redactedConfmapError{msg: "embedded collector config reference must resolve to a string"}
	}
	return strings.ReplaceAll(input, uri, repl), true, nil
}

func (e *preEscapeConfmapExpander) expandValue(value any) (any, bool, error) {
	switch v := value.(type) {
	case preEscapeExpandedValue:
		expanded, changed, err := e.expandValue(v.value)
		if err != nil {
			return nil, false, err
		}
		switch exp := expanded.(type) {
		case preEscapeExpandedValue, string:
			return exp, changed, nil
		}
		originalExpanded, originalChanged, err := e.expandValue(v.original)
		if err != nil {
			return expanded, changed, nil
		}
		if origStr, ok := originalExpanded.(string); ok {
			return preEscapeExpandedValue{
				value:    expanded,
				original: origStr,
			}, changed || originalChanged, nil
		}
		return expanded, changed, nil
	case string:
		if !strings.Contains(v, "${") || !strings.Contains(v, "}") {
			return value, false, nil
		}
		return e.findAndExpandURI(v)
	case []any:
		nslice := make([]any, 0, len(v))
		nchanged := false
		for _, elem := range v {
			val, changed, err := e.expandValue(elem)
			if err != nil {
				return nil, false, err
			}
			nslice = append(nslice, val)
			nchanged = nchanged || changed
		}
		return nslice, nchanged, nil
	case map[string]any:
		nmap := make(map[string]any, len(v))
		nchanged := false
		for _, mk := range slices.Sorted(maps.Keys(v)) {
			val, changed, err := e.expandValue(v[mk])
			if err != nil {
				return nil, false, err
			}
			nmap[mk] = val
			nchanged = nchanged || changed
		}
		return nmap, nchanged, nil
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(v)
		nmap := make(map[string]any, len(items))
		nchanged := false
		for _, item := range items {
			val, changed, err := e.expandValue(item.val)
			if err != nil {
				return nil, false, err
			}
			nmap[item.strKey] = val
			nchanged = nchanged || changed
		}
		return nmap, nchanged, nil
	}
	return value, false, nil
}

func (e *preEscapeConfmapExpander) expandRecursively(value any) (any, error) {
	for range 1000 {
		val, changed, err := e.expandValue(value)
		if err != nil {
			return nil, err
		}
		if !changed {
			return val, nil
		}
		value = val
	}
	return nil, errors.New("too many recursive expansions")
}

func expandBlockedPatternsPreservingEscapedDollars(inlineRoot any, lookupEnv func(string) (string, bool)) (any, error) {
	expander := &preEscapeConfmapExpander{
		ctx:      context.Background(),
		provider: &lookupEnvConfmapProvider{lookupEnv: lookupEnv},
	}
	defer expander.closeAll()
	return expander.expandRecursively(inlineRoot)
}

// hasUnclosedUnescapedConfmapInterpolation reports whether an assembled
// pre-escapeDollarSigns scalar retains an unclosed, unescaped confmap "${"
// reference. Following confmap@v1.71.0 expand.go findURI semantics, bare
// literal "{" characters (for example regex classes like "[{]") do not participate
// in "${...}" nesting, whereas escaped "$${...}" placeholders inside an open
// interpolation track their paired "}" so balanced defaults remain accepted and
// truncated defaults remain rejected.
func hasUnclosedUnescapedConfmapInterpolation(s string) bool {
	openDepth := 0
	for i := 0; i < len(s); {
		if s[i] == '$' {
			start := i
			for i < len(s) && s[i] == '$' {
				i++
			}
			if i < len(s) && s[i] == '{' {
				if (i-start)%2 == 1 || openDepth > 0 {
					openDepth++
				}
				i++
			}
			continue
		}
		if s[i] == '}' && openDepth > 0 {
			openDepth--
		}
		i++
	}
	return openDepth > 0
}

func preEscapeContainerAsValue(v any) any {
	if exp, ok := v.(preEscapeExpandedValue); ok {
		return exp.value
	}
	return v
}

func preEscapeElementAsString(v any) (string, bool) {
	switch x := v.(type) {
	case preEscapeExpandedValue:
		return x.original, true
	case string:
		return x, true
	default:
		return "", false
	}
}

func resolveInlineConfmap(
	confKey string,
	inlineRoot any,
	lookupEnv func(string) (string, bool),
) (*confmap.Conf, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	rootURI := collectorInlineConfmapScheme + ":" + confKey
	rootFactory := confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
		return &inlineConfmapProvider{
			scheme: collectorInlineConfmapScheme,
			uri:    rootURI,
			data:   map[string]any{confKey: inlineRoot},
		}
	})
	envFactory := confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
		return &lookupEnvConfmapProvider{lookupEnv: lookupEnv}
	})

	resolver, err := confmap.NewResolver(confmap.ResolverSettings{
		URIs:              []string{rootURI},
		ProviderFactories: []confmap.ProviderFactory{rootFactory, envFactory},
		DefaultScheme:     collectorEnvConfmapScheme,
	})
	if err != nil {
		return nil, sanitizeCollectorConfmapError(err)
	}
	ctx := context.Background()
	defer func() {
		_ = resolver.Shutdown(ctx)
	}()

	resolvedConf, err := resolver.Resolve(ctx)
	if err != nil {
		if _, preErr := expandBlockedPatternsPreservingEscapedDollars(map[string]any{confKey: inlineRoot}, lookupEnv); preErr != nil {
			return nil, sanitizeCollectorConfmapError(preErr)
		}
		return nil, sanitizeCollectorConfmapError(err)
	}
	return resolvedConf, nil
}

func unwrapConfmapValueTracked(v any, pathDesc string, preserveStrings bool, nilPaths map[string]struct{}) any {
	switch tv := v.(type) {
	case nil, string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64, time.Time, []string:
		return v
	case map[string]any:
		if tv == nil {
			return nil
		}
		out := make(map[string]any, len(tv))
		for _, k := range slices.Sorted(maps.Keys(tv)) {
			childPath := k
			if pathDesc != "" {
				childPath = pathDesc + "." + k
			}
			out[k] = unwrapConfmapValueTracked(tv[k], childPath, preserveStrings, nilPaths)
		}
		return out
	case map[any]any:
		if tv == nil {
			return nil
		}
		items, _ := sortedAnyYAMLMapEntries(tv)
		out := make(map[string]any, len(items))
		for _, item := range items {
			childPath := item.strKey
			if pathDesc != "" {
				childPath = pathDesc + "." + item.strKey
			}
			out[item.strKey] = unwrapConfmapValueTracked(item.val, childPath, preserveStrings, nilPaths)
		}
		return out
	case []any:
		if tv == nil {
			return nil
		}
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = unwrapConfmapValueTracked(elem, fmt.Sprintf("%s[%d]", pathDesc, i), preserveStrings, nilPaths)
		}
		return out
	default:
		// Public confmap.Conf.Get() stops unwrapping after the outer
		// internal.ExpandedValue when a whole-map env var itself contains nested
		// env expressions; decode through confmap to unwrap all nested levels
		// while preserving original strings on declared string fields.
		var rawHolder struct {
			V any `mapstructure:"v"`
		}
		if err := confmap.NewFromStringMap(map[string]any{"v": v}).Unmarshal(&rawHolder); err != nil {
			return v
		}
		if preserveStrings && preserveResolvedCollectorStringPath(pathDesc) {
			var strHolder struct {
				V string `mapstructure:"v"`
			}
			if strErr := confmap.NewFromStringMap(map[string]any{"v": v}).Unmarshal(&strHolder); strErr == nil {
				return strHolder.V
			}
		}
		res := unwrapConfmapValueTracked(rawHolder.V, pathDesc, preserveStrings, nilPaths)
		if res == nil && nilPaths != nil && pathDesc != "" {
			nilPaths[pathDesc] = struct{}{}
		}
		return res
	}
}

type collectorSQConfmapNullSizers struct {
	sizer      bool
	batchSizer bool
}

func (s collectorSQConfmapNullSizers) merge(other collectorSQConfmapNullSizers) collectorSQConfmapNullSizers {
	return collectorSQConfmapNullSizers{
		sizer:      s.sizer || other.sizer,
		batchSizer: s.batchSizer || other.batchSizer,
	}
}

func extractSQNullSizers(nilPaths map[string]struct{}, basePrefix string) collectorSQConfmapNullSizers {
	if len(nilPaths) == 0 {
		return collectorSQConfmapNullSizers{}
	}
	_, sizer := nilPaths[basePrefix+"sending_queue.sizer"]
	_, batchSizer := nilPaths[basePrefix+"sending_queue.batch.sizer"]
	return collectorSQConfmapNullSizers{
		sizer:      sizer,
		batchSizer: batchSizer,
	}
}

func rawSendingQueueBatchHasExplicitSizer(resolvedSQ any) bool {
	sqMap, ok := resolvedSQ.(map[string]any)
	if !ok || sqMap == nil {
		return false
	}
	batchMap, ok := sqMap["batch"].(map[string]any)
	if !ok || batchMap == nil {
		return false
	}
	_, exists := batchMap["sizer"]
	return exists
}

func applyConfmapNullSizersToQueue(
	qs *configoptional.Optional[exporterhelper.QueueBatchConfig],
	resolvedSQ any,
	sizers collectorSQConfmapNullSizers,
) {
	if qs == nil || (!sizers.sizer && !sizers.batchSizer) {
		return
	}
	q := qs.Get()
	if q == nil {
		return
	}
	if sizers.sizer {
		q.Sizer = exporterhelper.RequestSizerType{}
	}
	b := q.Batch.Get()
	if b == nil {
		return
	}
	if sizers.batchSizer {
		b.Sizer = exporterhelper.RequestSizerType{}
		return
	}
	if sizers.sizer && !rawSendingQueueBatchHasExplicitSizer(resolvedSQ) {
		b.Sizer = exporterhelper.RequestSizerType{}
	}
}

func interpolatedKeyTargetsStorage(k string, lookupEnv func(string) (string, bool)) bool {
	if !hasUnescapedConfmapInterpolation(k) {
		return false
	}
	resolvedConf, err := resolveInlineConfmap("key", k, lookupEnv)
	if err != nil || resolvedConf == nil {
		return true
	}
	resolvedVal := unwrapConfmapValueTracked(resolvedConf.Get("key"), "sending_queue_key", false, nil)
	if resolvedVal == nil {
		return true
	}
	return strings.TrimSpace(fmt.Sprint(resolvedVal)) == "storage"
}

func normalizeSendingQueueStorageWithConfmap(
	rawSQNode any,
	resolvedSQNode any,
	diagExporterID string,
	bodyFromEnv bool,
	lookupEnv func(string) (string, bool),
) (bool, error) {
	interpolated := bodyFromEnv
	if rawSQStr, isStr := rawSQNode.(string); isStr && hasUnescapedConfmapInterpolation(rawSQStr) {
		interpolated = true
	}
	hasInterpStorageKey := false
	rawSQMap, ok := rawSQNode.(map[string]any)
	if !ok || rawSQMap == nil {
		if rawSQAnyMap, isAny := rawSQNode.(map[any]any); isAny && rawSQAnyMap != nil {
			if normRaw, normErr := normalizeNestedMapsToStringKeys(rawSQAnyMap); normErr == nil {
				rawSQMap, _ = normRaw.(map[string]any)
			} else {
				for k := range rawSQAnyMap {
					if interpolatedKeyTargetsStorage(fmt.Sprint(k), lookupEnv) {
						hasInterpStorageKey = true
						break
					}
				}
			}
		}
	}
	if !hasInterpStorageKey && rawSQMap != nil {
		for k := range rawSQMap {
			if interpolatedKeyTargetsStorage(k, lookupEnv) {
				hasInterpStorageKey = true
				break
			}
		}
	}
	if hasInterpStorageKey {
		interpolated = true
	}
	var stVal any
	hasResolved := false
	if resolvedSQMap, isResMap := resolvedSQNode.(map[string]any); isResMap && resolvedSQMap != nil {
		if v, exists := resolvedSQMap["storage"]; exists {
			stVal = v
			hasResolved = true
		}
	}
	if rawSQMap != nil {
		rawStorage, hasStorage := rawSQMap["storage"]
		if !hasStorage && hasResolved {
			interpolated = true
		}
		if hasStorage {
			if origStID, isStr := rawStorage.(string); isStr && hasUnescapedConfmapInterpolation(origStID) {
				interpolated = true
				resolvedStorageConf, stErr := resolveInlineConfmap("storage", origStID, lookupEnv)
				if stErr != nil {
					return true, fmt.Errorf("resolving collector exporter %q sending_queue.storage: %w", diagExporterID, stErr)
				}
				if resolvedStorageConf != nil {
					stVal = unwrapConfmapValueTracked(
						resolvedStorageConf.Get("storage"),
						"exporters."+diagExporterID+".sending_queue.storage",
						false,
						nil,
					)
				} else {
					stVal = nil
				}
				normStVal, normErr := normalizeNestedMapsToStringKeys(stVal)
				if normErr != nil {
					return true, normErr
				}
				stVal = normStVal
				hasResolved = true
				if resolvedSQMap, ok := resolvedSQNode.(map[string]any); ok && resolvedSQMap != nil {
					resolvedSQMap["storage"] = stVal
				}
			} else if !hasResolved {
				stVal = rawStorage
				hasResolved = true
			}
		}
	} else if hasResolved {
		interpolated = true
	}
	if !hasResolved || stVal == nil {
		return interpolated, nil
	}
	stStr, isStr := stVal.(string)
	if !isStr {
		if interpolated {
			return true, fmt.Errorf("collector exporter %q sending_queue.storage must be a string extension ID, got %s", diagExporterID, describeYAMLValueKind(stVal))
		}
		return false, fmt.Errorf("collector exporter %q sending_queue.storage must be a string extension ID, got %T", diagExporterID, stVal)
	}
	if strings.TrimSpace(stStr) == "" {
		return interpolated, fmt.Errorf("collector exporter %q sending_queue.storage must not be empty", diagExporterID)
	}
	var stID component.ID
	if idErr := stID.UnmarshalText([]byte(stStr)); idErr != nil {
		if interpolated {
			return true, fmt.Errorf("collector exporter %q sending_queue.storage is not a valid extension ID", diagExporterID)
		}
		return false, fmt.Errorf("collector exporter %q sending_queue.storage %q is not a valid extension ID: %w", diagExporterID, stStr, idErr)
	}
	return interpolated, nil
}

func extractSanitizedConfmapExporter(resolvedConf *confmap.Conf, confKey, diagPath string) (*confmap.Conf, any, collectorSQConfmapNullSizers) {
	if resolvedConf == nil {
		return nil, nil, collectorSQConfmapNullSizers{}
	}
	rawVal := resolvedConf.Get(confKey)
	if rawVal == nil {
		return nil, nil, collectorSQConfmapNullSizers{}
	}
	nilPaths := make(map[string]struct{})
	plainVal := unwrapConfmapValueTracked(rawVal, diagPath, true, nilPaths)
	nullSizers := extractSQNullSizers(nilPaths, diagPath+".")
	subConf, subErr := resolvedConf.Sub(confKey)
	if subErr != nil {
		return nil, plainVal, nullSizers
	}
	return subConf, plainVal, nullSizers
}

func resolveCollectorScalarWithConfmap(raw string, lookupEnv func(string) (string, bool)) (string, error) {
	resolvedConf, err := resolveInlineConfmap("value", raw, lookupEnv)
	if err != nil {
		return "", err
	}
	container := resolvedConf.Get("value")
	resolvedStr, ok := container.(string)
	if !ok {
		return "", fmt.Errorf("expected string, got %s", describeYAMLValueKind(container))
	}
	if strings.Contains(resolvedStr, "${") {
		preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(raw, lookupEnv)
		if preErr != nil {
			return "", sanitizeCollectorConfmapError(preErr)
		}
		preStr, preOK := preEscapeElementAsString(preExpanded)
		if !preOK || hasUnclosedUnescapedConfmapInterpolation(preStr) {
			return "", errors.New("unclosed ${...} reference")
		}
	}
	return resolvedStr, nil
}

func resolveCollectorStringSliceWithConfmap(raw string, lookupEnv func(string) (string, bool)) ([]string, error) {
	resolvedConf, err := resolveInlineConfmap("exporters", raw, lookupEnv)
	if err != nil {
		return nil, err
	}
	container := resolvedConf.Get("exporters")
	if container == nil {
		return nil, nil
	}
	if resolvedStr, isStr := container.(string); isStr {
		if strings.Contains(resolvedStr, "${") {
			preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(raw, lookupEnv)
			if preErr != nil {
				return nil, sanitizeCollectorConfmapError(preErr)
			}
			preStr, preOK := preEscapeElementAsString(preExpanded)
			if !preOK || hasUnclosedUnescapedConfmapInterpolation(preStr) {
				return nil, errors.New("unclosed ${...} reference")
			}
		}
		return nil, errors.New("expected YAML sequence of strings, got string")
	}
	list, err := extractYAMLStringSlice(container)
	if err != nil {
		return nil, err
	}
	for _, elem := range list {
		if !strings.Contains(elem, "${") {
			continue
		}
		preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(raw, lookupEnv)
		if preErr != nil {
			return nil, sanitizeCollectorConfmapError(preErr)
		}
		preSeq, isSeq := preEscapeContainerAsValue(preExpanded).([]any)
		if !isSeq || len(preSeq) != len(list) {
			return nil, errors.New("unclosed ${...} reference")
		}
		for i, resolvedElem := range list {
			if !strings.Contains(resolvedElem, "${") {
				continue
			}
			preStr, ok := preEscapeElementAsString(preSeq[i])
			if !ok || hasUnclosedUnescapedConfmapInterpolation(preStr) {
				return nil, errors.New("unclosed ${...} reference")
			}
		}
		break
	}
	return list, nil
}

func resolveBlockedPatternsWithConfmap(
	inlineRoot any,
	exporterPath string,
	lookupEnv func(string) (string, bool),
) (any, []any, []string, error) {
	resolvedConf, err := resolveInlineConfmap("blocked_value_patterns", inlineRoot, lookupEnv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: %w", exporterPath, err)
	}

	container := resolvedConf.Get("blocked_value_patterns")
	if container == nil {
		return nil, nil, nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings, got null", exporterPath)
	}
	rawSeq, isSeq := container.([]any)
	if !isSeq {
		return container, nil, nil, nil
	}
	if len(rawSeq) == 0 {
		return container, rawSeq, []string{}, nil
	}

	var decoded struct {
		Patterns []string `mapstructure:"blocked_value_patterns"`
	}
	if err := resolvedConf.Unmarshal(&decoded); err != nil {
		if m := confmapDecodePatternIndexPattern.FindStringSubmatch(err.Error()); len(m) == 2 {
			if idx, pErr := strconv.Atoi(m[1]); pErr == nil && idx >= 0 && idx < len(rawSeq) {
				return nil, nil, nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got %s", exporterPath, idx, describeYAMLValueKind(rawSeq[idx]))
			}
		}
		for i, elem := range rawSeq {
			switch elem.(type) {
			case string, []any, map[string]any, map[any]any:
			default:
				return nil, nil, nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got %s", exporterPath, i, describeYAMLValueKind(elem))
			}
		}
		for i, elem := range rawSeq {
			if _, ok := elem.(string); !ok {
				return nil, nil, nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got %s", exporterPath, i, describeYAMLValueKind(elem))
			}
		}
		return nil, nil, nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings", exporterPath)
	}
	if len(decoded.Patterns) != len(rawSeq) {
		return nil, nil, nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings", exporterPath)
	}
	return container, rawSeq, decoded.Patterns, nil
}

func resolveAndValidateCollectorBlockedValuePatterns(rawPatterns any, exporterPath string, lookupEnv func(string) (string, bool)) ([]string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	var inlineRoot any
	switch v := rawPatterns.(type) {
	case nil:
		return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings, got null", exporterPath)
	case string:
		inlineRoot = v
	case []string:
		seq := make([]any, len(v))
		for i, s := range v {
			seq[i] = s
		}
		inlineRoot = seq
	case []any:
		for i, elem := range v {
			if _, ok := elem.(string); !ok {
				return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got %s", exporterPath, i, describeYAMLValueKind(elem))
			}
		}
		inlineRoot = slices.Clone(v)
	default:
		return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings, got %s", exporterPath, describeYAMLValueKind(rawPatterns))
	}

	container, rawSeq, decodedPatterns, err := resolveBlockedPatternsWithConfmap(inlineRoot, exporterPath, lookupEnv)
	if err != nil {
		return nil, err
	}

	if rawSeq == nil {
		if containerStr, ok := container.(string); ok && strings.Contains(containerStr, "${") {
			preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(inlineRoot, lookupEnv)
			if preErr != nil {
				return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: unclosed collector config reference", exporterPath)
			}
			if preStr, preOK := preEscapeElementAsString(preExpanded); preOK && hasUnclosedUnescapedConfmapInterpolation(preStr) {
				return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: unclosed collector config reference", exporterPath)
			}
		}
		return nil, fmt.Errorf("reading %s.redaction.blocked_value_patterns: expected YAML sequence of strings, got %s", exporterPath, describeYAMLValueKind(container))
	}
	if len(rawSeq) == 0 {
		return []string{}, nil
	}

	var preSeq []any
	var preErr error
	hasCheckedUnclosed := false
	for _, p := range decodedPatterns {
		if strings.Contains(p, "${") {
			var preExpanded any
			preExpanded, preErr = expandBlockedPatternsPreservingEscapedDollars(inlineRoot, lookupEnv)
			if preErr == nil {
				var isSeq bool
				preSeq, isSeq = preEscapeContainerAsValue(preExpanded).([]any)
				if !isSeq {
					preErr = errors.New("expected YAML sequence")
				}
			}
			hasCheckedUnclosed = true
			break
		}
	}

	patterns := make([]string, 0, len(decodedPatterns))
	for i, resolvedElem := range decodedPatterns {
		if rawSeq[i] == nil && strings.TrimSpace(resolvedElem) == "" {
			return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: expected string, got null", exporterPath, i)
		}
		if hasCheckedUnclosed && strings.Contains(resolvedElem, "${") {
			if preErr != nil || i >= len(preSeq) {
				return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: unclosed collector config reference", exporterPath, i)
			}
			if preStr, ok := preEscapeElementAsString(preSeq[i]); !ok || hasUnclosedUnescapedConfmapInterpolation(preStr) {
				return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: unclosed collector config reference", exporterPath, i)
			}
		}
		if strings.TrimSpace(resolvedElem) == "" {
			return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: pattern must not be empty", exporterPath, i)
		}
		re, compErr := regexp.Compile(resolvedElem)
		if compErr != nil {
			return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: invalid regular expression", exporterPath, i)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("%s.redaction.blocked_value_patterns[%d]: pattern matches empty strings", exporterPath, i)
		}
		patterns = append(patterns, resolvedElem)
	}
	if err := validateRedactedValuePatternCombination(patterns, exporterPath); err != nil {
		return nil, err
	}
	return patterns, nil
}

func resolveCollectorYAMLBoolWithLookup(raw any, fieldPath string, lookupEnv func(string) (string, bool)) (bool, error) {
	return resolveCollectorYAMLBoolWithLookupWithOptions(raw, fieldPath, lookupEnv, false)
}

func resolveCollectorYAMLBoolWithLookupWithOptions(raw any, fieldPath string, lookupEnv func(string) (string, bool), forceRedact bool) (bool, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if raw == nil {
		return false, nil
	}
	switch v := raw.(type) {
	case bool:
		return v, nil
	case string:
		hasInterpolated := forceRedact || hasUnescapedConfmapInterpolation(v)
		if isSingleStandaloneConfmapExpr(v) {
			resolvedVal, resErr := resolveCollectorEnvYAMLValueWithOptions(v, fieldPath, lookupEnv, hasInterpolated)
			if resErr != nil {
				return false, resErr
			}
			var boolDst struct {
				Enabled bool `mapstructure:"enabled"`
			}
			if uErr := confmap.NewFromStringMap(map[string]any{"enabled": resolvedVal}).Unmarshal(&boolDst); uErr != nil {
				if hasInterpolated {
					return false, fmt.Errorf("parsing %s boolean: %w", fieldPath, strconv.ErrSyntax)
				}
				return false, fmt.Errorf("parsing %s boolean %v: %w", fieldPath, resolvedVal, uErr)
			}
			return boolDst.Enabled, nil
		}
		resolved, err := resolveCollectorEnvStringWithOptions(v, lookupEnv, hasInterpolated)
		if err != nil {
			return false, fmt.Errorf("resolving %s: %w", fieldPath, err)
		}
		if strings.TrimSpace(resolved) != resolved {
			if hasInterpolated {
				return false, fmt.Errorf("parsing %s boolean: %w", fieldPath, strconv.ErrSyntax)
			}
			return false, fmt.Errorf("parsing %s boolean %q: %w", fieldPath, resolved, strconv.ErrSyntax)
		}
		if resolved == "" {
			if hasInterpolated {
				return false, fmt.Errorf("parsing %s boolean: %w", fieldPath, strconv.ErrSyntax)
			}
			return false, fmt.Errorf("parsing %s boolean %q: %w", fieldPath, resolved, strconv.ErrSyntax)
		}
		parsed, err := strconv.ParseBool(resolved)
		if err != nil {
			if hasInterpolated {
				return false, fmt.Errorf("parsing %s boolean: %w", fieldPath, strconv.ErrSyntax)
			}
			return false, fmt.Errorf("parsing %s boolean %q: %w", fieldPath, resolved, err)
		}
		return parsed, nil
	default:
		return false, fmt.Errorf("%s must be a boolean, got %T", fieldPath, raw)
	}
}

func preserveResolvedCollectorStringPath(pathDesc string) bool {
	for _, suffix := range []string{
		".table",
		".project",
		".dataset",
		".location",
		".partition_granularity",
		".kms_key_name",
		".max_staleness",
		".log_name_attribute",
		".insert_id_attribute",
		".search_index.analyzer",
		".credentials.file",
		".credentials.json",
		".credentials.impersonate_service_account",
		".credentials.quota_project",
		".credentials.universe_domain",
		".endpoint.url",
		".endpoint.admin_url",
		".write.compression",
		".redaction.mask_replacement",
		".offload.bucket",
		".offload.prefix",
		".offload.authorizer",
		".path",
		".format",
		".compression",
		".group_by.resource_attribute",
		".directory_permissions",
	} {
		if pathDesc == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(pathDesc, suffix) {
			return true
		}
	}
	for _, elemSub := range []string{
		".credentials.impersonate_delegates[",
		".clustering[",
		".search_index.columns[",
		".sending_queue.batch.partition.metadata_keys[",
		".redaction.blocked_keys[",
		".redaction.blocked_key_patterns[",
		".redaction.blocked_value_patterns[",
		".output_paths[",
	} {
		if idx := strings.Index(pathDesc, elemSub); idx >= 0 && strings.HasSuffix(pathDesc, "]") {
			return true
		}
	}
	return strings.Contains(pathDesc, ".labels.")
}

func appendResolvedYAMLChildPath(parentPath, key string) string {
	if parentPath == "" {
		return key
	}
	if hasUnescapedConfmapInterpolation(key) {
		return parentPath + ".*"
	}
	return parentPath + "." + key
}

func resolveCollectorEnvYAMLValueWithOptions(raw any, pathDesc string, lookupEnv func(string) (string, bool), redactValues bool) (any, error) {
	return resolveCollectorEnvYAMLValueTracked(raw, pathDesc, lookupEnv, redactValues, nil)
}

func resolveCollectorEnvYAMLValueTracked(raw any, pathDesc string, lookupEnv func(string) (string, bool), redactValues bool, nilPaths map[string]struct{}) (any, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	switch v := raw.(type) {
	case map[string]any:
		if v == nil {
			return nil, nil
		}
		cloned := make(map[string]any, len(v))
		for _, k := range slices.Sorted(maps.Keys(v)) {
			val := v[k]
			childPath := appendResolvedYAMLChildPath(pathDesc, k)
			resolvedVal, err := resolveCollectorEnvYAMLValueTracked(val, childPath, lookupEnv, redactValues, nilPaths)
			if err != nil {
				return nil, err
			}
			cloned[k] = resolvedVal
		}
		return cloned, nil
	case map[any]any:
		if v == nil {
			return nil, nil
		}
		if err := rejectCollidingYAMLMapKeys(v, pathDesc, false); err != nil {
			return nil, err
		}
		entries, err := sortedAnyYAMLMapEntries(v)
		if err != nil {
			return nil, err
		}
		cloned := make(map[any]any, len(v))
		for _, item := range entries {
			childPath := appendResolvedYAMLChildPath(pathDesc, item.strKey)
			resolvedVal, err := resolveCollectorEnvYAMLValueTracked(item.val, childPath, lookupEnv, redactValues, nilPaths)
			if err != nil {
				return nil, err
			}
			cloned[item.rawKey] = resolvedVal
		}
		return cloned, nil
	case []any:
		if v == nil {
			return nil, nil
		}
		cloned := make([]any, len(v))
		for idx, val := range v {
			childPath := fmt.Sprintf("%s[%d]", pathDesc, idx)
			resolvedVal, err := resolveCollectorEnvYAMLValueTracked(val, childPath, lookupEnv, redactValues, nilPaths)
			if err != nil {
				return nil, err
			}
			cloned[idx] = resolvedVal
		}
		return cloned, nil
	case string:
		if !strings.Contains(v, "$") {
			return v, nil
		}
		resolved, err := resolveCollectorEnvStringWithOptions(v, lookupEnv, redactValues)
		if err != nil {
			return nil, fmt.Errorf("resolving %s: %w", pathDesc, err)
		}
		if preserveResolvedCollectorStringPath(pathDesc) {
			return resolved, nil
		}
		if isSingleStandaloneConfmapExpr(v) {
			resolvedConf, confErr := resolveInlineConfmap("value", v, lookupEnv)
			if confErr == nil {
				var unwrapped any
				if resolvedConf != nil {
					unwrapped = unwrapConfmapValueTracked(resolvedConf.Get("value"), pathDesc, true, nilPaths)
				}
				switch unwrapped.(type) {
				case map[string]any, map[any]any, []any:
					if err := rejectCollidingYAMLMapKeys(unwrapped, pathDesc, false); err != nil {
						return nil, err
					}
				}
				if unwrapped == nil && nilPaths != nil && pathDesc != "" {
					nilPaths[pathDesc] = struct{}{}
				}
				return unwrapped, nil
			}
			if strings.Contains(confErr.Error(), "multi-document YAML") ||
				strings.Contains(confErr.Error(), "ambiguous duplicate map keys") {
				return nil, fmt.Errorf("resolving %s: %w", pathDesc, confErr)
			}
			// Fall back to yaml.Unmarshal only when confmap YAML retrieval fails
			// (such as integer-keyed YAML maps) so whitespace-padded scalars that
			// confmap accepts directly retain exact collector semantics.
			var parsed any
			if yamlErr := yaml.Unmarshal([]byte(resolved), &parsed); yamlErr == nil {
				if err := rejectCollidingYAMLMapKeys(parsed, pathDesc, false); err != nil {
					return nil, err
				}
				if parsed == nil && nilPaths != nil && pathDesc != "" {
					nilPaths[pathDesc] = struct{}{}
				}
				return parsed, nil
			}
			return nil, fmt.Errorf("resolving %s: %w", pathDesc, confErr)
		}
		return resolved, nil
	default:
		return raw, nil
	}
}

func decodeCollectorCredentialsMap(
	exporterID, exporterPath string,
	resolvedCredMap map[string]any,
	dst *bigqueryexporter.CredentialsConfig,
	forceRedactKeys bool,
) error {
	keys := make([]string, 0, len(resolvedCredMap))
	for k := range resolvedCredMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		val := resolvedCredMap[k]
		if val == nil {
			continue
		}
		switch k {
		case "file", "json", "impersonate_service_account", "quota_project", "universe_domain":
			if _, ok := val.(string); !ok {
				return fmt.Errorf("decoding collector exporter %q credentials config: %s.credentials.%s must be a string, got %T", exporterID, exporterPath, k, val)
			}
		case "impersonate_delegates":
			if _, err := extractYAMLStringSlice(val); err != nil {
				return fmt.Errorf("decoding collector exporter %q credentials config: %s.credentials.%s: %w", exporterID, exporterPath, k, err)
			}
		default:
			if forceRedactKeys {
				return fmt.Errorf("decoding collector exporter %q credentials config: unsupported key in %s.credentials", exporterID, exporterPath)
			}
			return fmt.Errorf("decoding collector exporter %q credentials config: unsupported key %q in %s.credentials", exporterID, k, exporterPath)
		}
	}
	if err := confmap.NewFromStringMap(resolvedCredMap).Unmarshal(dst); err != nil {
		return fmt.Errorf("decoding collector exporter %q credentials config: invalid %s.credentials configuration", exporterID, exporterPath)
	}
	return nil
}

func decodeCollectorEndpointMap(
	exporterID, exporterPath string,
	resolvedEPMap map[string]any,
	dst *bigqueryexporter.EndpointConfig,
	forceRedactKeys bool,
) error {
	keys := make([]string, 0, len(resolvedEPMap))
	for k := range resolvedEPMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		val := resolvedEPMap[k]
		if val == nil {
			continue
		}
		switch k {
		case "url", "admin_url":
			if _, ok := val.(string); !ok {
				return fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.%s must be a string, got %T", exporterID, exporterPath, k, val)
			}
		case "insecure", "without_authentication":
			if _, ok := val.(bool); !ok {
				return fmt.Errorf("decoding collector exporter %q endpoint config: %s.endpoint.%s must be a boolean, got %T", exporterID, exporterPath, k, val)
			}
		default:
			if forceRedactKeys {
				return fmt.Errorf("decoding collector exporter %q endpoint config: unsupported key in %s.endpoint", exporterID, exporterPath)
			}
			return fmt.Errorf("decoding collector exporter %q endpoint config: unsupported key %q in %s.endpoint", exporterID, k, exporterPath)
		}
	}
	if err := confmap.NewFromStringMap(resolvedEPMap).Unmarshal(dst); err != nil {
		return fmt.Errorf("decoding collector exporter %q endpoint config: invalid %s.endpoint configuration", exporterID, exporterPath)
	}
	return nil
}

func extractYAMLStringSlice(raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("expected string item in YAML sequence, got %T", item)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected YAML sequence of strings, got %T", raw)
	}
}

func parseComponentID(raw string) (component.ID, bool) {
	var parsed component.ID
	if err := parsed.UnmarshalText([]byte(raw)); err != nil {
		return component.ID{}, false
	}
	return parsed, true
}

func canonicalComponentID(raw string) (string, bool) {
	parsed, ok := parseComponentID(raw)
	if !ok {
		return "", false
	}
	return parsed.String(), true
}

func sameComponentID(a, b string) bool {
	if a == b {
		return true
	}
	pa, okA := parseComponentID(a)
	pb, okB := parseComponentID(b)
	return okA && okB && pa == pb
}

func isBigQueryComponentID(id string) bool {
	parsed, ok := parseComponentID(id)
	return ok && parsed.Type().String() == "bigquery"
}

// exporterRequiresNonEmptyConfig reports whether id is excluded from the
// allowlist of exporter types known to have valid empty default configs when a
// non-canonical exporters: key misses conf.Sub(id.String()) during collector
// unmarshaling.
//
// Custom distribution allowlist contract:
//   - Canonical unused keys (e.g. "custom/a": {}) pass non-canonical validation
//     and are pruned before launching otelcol-bq.
//   - Non-canonical keys of unfamiliar types (e.g. "custom /a": {}, "kafka /a": {})
//     are rejected fail-closed.
//   - Non-canonical keys of explicitly allowlisted empty-default types ("debug /a": {},
//     "nop /a": {}) are permitted and pruned.
//
// Bundled stock exporters with strict field validation ("file", plus "debug" when
// canonical) are validated before pruning.
func exporterRequiresNonEmptyConfig(id component.ID) bool {
	switch id.Type().String() {
	case "debug", "nop":
		return false
	default:
		return true
	}
}

type debugTelemetryLevel int32

const (
	debugLevelNone debugTelemetryLevel = iota - 1
	debugLevelBasic
	debugLevelNormal
	debugLevelDetailed
)

func (l debugTelemetryLevel) String() string {
	switch l {
	case debugLevelNone:
		return "None"
	case debugLevelBasic:
		return "Basic"
	case debugLevelNormal:
		return "Normal"
	case debugLevelDetailed:
		return "Detailed"
	default:
		return ""
	}
}

func (l debugTelemetryLevel) MarshalText() ([]byte, error) {
	return []byte(l.String()), nil
}

func (l *debugTelemetryLevel) UnmarshalText(text []byte) error {
	if l == nil {
		return errors.New("cannot unmarshal to a nil *debugTelemetryLevel")
	}
	str := strings.ToLower(string(text))
	switch str {
	case "none":
		*l = debugLevelNone
		return nil
	case "basic":
		*l = debugLevelBasic
		return nil
	case "normal":
		*l = debugLevelNormal
		return nil
	case "detailed":
		*l = debugLevelDetailed
		return nil
	default:
		return fmt.Errorf("unknown metrics level %q", str)
	}
}

type debugExporterConfig struct {
	Verbosity          debugTelemetryLevel `mapstructure:"verbosity,omitempty"`
	SamplingInitial    int                 `mapstructure:"sampling_initial"`
	SamplingThereafter int                 `mapstructure:"sampling_thereafter"`
	UseInternalLogger  bool                `mapstructure:"use_internal_logger"`
	OutputPaths        []string            `mapstructure:"output_paths"`
	SendingQueue       any                 `mapstructure:"sending_queue"`
}

func (c *debugExporterConfig) Validate() error {
	if c.Verbosity != debugLevelBasic && c.Verbosity != debugLevelNormal && c.Verbosity != debugLevelDetailed {
		return fmt.Errorf("verbosity level %q is not supported", c.Verbosity.String())
	}
	if c.UseInternalLogger && c.OutputPaths != nil {
		return errors.New("output_paths is not supported when use_internal_logger is true")
	}
	if !c.UseInternalLogger && c.OutputPaths != nil && len(c.OutputPaths) == 0 {
		return errors.New("output_paths must not be empty when use_internal_logger is false")
	}
	return nil
}

type fileExporterRotationConfig struct {
	MaxMegabytes int  `mapstructure:"max_megabytes"`
	MaxDays      int  `mapstructure:"max_days"`
	MaxBackups   int  `mapstructure:"max_backups"`
	LocalTime    bool `mapstructure:"localtime"`
}

type fileExporterGroupByConfig struct {
	Enabled           bool   `mapstructure:"enabled"`
	ResourceAttribute string `mapstructure:"resource_attribute"`
	MaxOpenFiles      int    `mapstructure:"max_open_files"`
}

type fileExporterCompressionParams struct {
	Level int `mapstructure:"level"`
}

type fileExporterConfig struct {
	Path                 string                        `mapstructure:"path"`
	Append               bool                          `mapstructure:"append"`
	Rotation             *fileExporterRotationConfig   `mapstructure:"rotation"`
	FormatType           string                        `mapstructure:"format"`
	Encoding             *component.ID                 `mapstructure:"encoding"`
	Compression          string                        `mapstructure:"compression"`
	CompressionParams    fileExporterCompressionParams `mapstructure:"compression_params"`
	FlushInterval        time.Duration                 `mapstructure:"flush_interval"`
	GroupBy              *fileExporterGroupByConfig    `mapstructure:"group_by"`
	CreateDirectory      bool                          `mapstructure:"create_directory"`
	DirectoryPermissions string                        `mapstructure:"directory_permissions"`
}

func (c *fileExporterConfig) Validate() error {
	if c.Path == "" {
		return errors.New("path must be non-empty")
	}
	if c.Append && c.Rotation != nil {
		return errors.New("append and rotation enabled at the same time is not supported")
	}
	if c.Rotation != nil && (c.Rotation.MaxMegabytes < 0 || c.Rotation.MaxDays < 0 || c.Rotation.MaxBackups < 0) {
		return errors.New("rotation max_megabytes, max_days and max_backups must not be negative")
	}
	if c.FormatType != "json" && c.FormatType != "proto" {
		return errors.New("format type is not supported")
	}
	if c.Compression != "" && c.Compression != "zstd" {
		return errors.New("compression is not supported")
	}
	if c.FlushInterval < 0 {
		return errors.New("flush_interval must be larger than zero")
	}
	if c.GroupBy != nil && c.GroupBy.Enabled {
		if strings.Count(c.Path, "*") != 1 {
			return errors.New("path must contain exactly one * when group_by is enabled")
		}
		if strings.HasPrefix(c.Path, "*") {
			return errors.New("path must not start with * when group_by is enabled")
		}
		if c.GroupBy.ResourceAttribute == "" {
			return errors.New("resource_attribute must not be empty when group_by is enabled")
		}
		if c.GroupBy.MaxOpenFiles <= 0 {
			return errors.New("max_open_files must be positive when group_by is enabled")
		}
	}
	if c.CreateDirectory {
		if c.DirectoryPermissions != "" {
			permissions, err := strconv.ParseInt(c.DirectoryPermissions, 8, 32)
			if err != nil {
				return errors.New("directory_permissions value must be a valid octal representation")
			}
			if permissions&int64(os.ModePerm) != permissions {
				return errors.New("directory_permissions contain invalid bits for file access")
			}
		}
	} else if c.DirectoryPermissions != "" {
		return errors.New("directory_permissions requires create_directory to be true")
	}
	return nil
}

func validateBundledInactiveExporterConfig(
	expID component.ID,
	diagKey string,
	rawExp any,
	bodyFromEnv bool,
	envConf *confmap.Conf,
	envNullSizers collectorSQConfmapNullSizers,
	lookupEnv func(string) (string, bool),
) error {
	typ := expID.Type().String()
	if typ != "debug" && typ != "file" {
		return nil
	}
	var (
		resolvedMap  map[string]any
		rawForScrub  any
		decodeConf   *confmap.Conf
		sqNullSizers = envNullSizers
	)
	if bodyFromEnv {
		if rawExp == nil {
			resolvedMap = map[string]any{}
		} else {
			normAny, err := normalizeNestedMapsToStringKeys(rawExp)
			if err != nil {
				return err
			}
			m, ok := normAny.(map[string]any)
			if !ok {
				return fmt.Errorf("collector exporter %q must be a YAML map or null", diagKey)
			}
			resolvedMap = m
		}
		rawForScrub = map[string]any{}
		decodeConf = envConf
		if decodeConf == nil {
			decodeConf = confmap.NewFromStringMap(resolvedMap)
		}
	} else {
		rawNode := rawExp
		if rawNode == nil {
			rawNode = map[string]any{}
		}
		nilPaths := make(map[string]struct{})
		resolvedAny, err := resolveCollectorEnvYAMLValueTracked(rawNode, "exporters."+diagKey, lookupEnv, true, nilPaths)
		if err != nil {
			return err
		}
		sqNullSizers = sqNullSizers.merge(extractSQNullSizers(nilPaths, "exporters."+diagKey+"."))
		normAny, err := normalizeNestedMapsToStringKeys(resolvedAny)
		if err != nil {
			return err
		}
		m, ok := normAny.(map[string]any)
		if !ok {
			return fmt.Errorf("collector exporter %q must be a YAML map or null", diagKey)
		}
		resolvedMap = m
		rawForScrub = rawNode
		decodeConf = confmap.NewFromStringMap(resolvedMap)
	}

	if err := rejectExporterBodyDelimiterKeysWithOptions(resolvedMap, diagKey, "exporters."+diagKey, []string{"exporters", diagKey}, true); err != nil {
		return err
	}

	switch typ {
	case "debug":
		dbgCfg := debugExporterConfig{
			Verbosity:          debugLevelBasic,
			SamplingInitial:    2,
			SamplingThereafter: 1,
			UseInternalLogger:  true,
		}
		if err := decodeConf.Unmarshal(&dbgCfg); err != nil {
			return fmt.Errorf("decoding collector exporter %q config: %w", diagKey, scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawForScrub, resolvedMap, err, bodyFromEnv, lookupEnv))
		}
		if sqVal, hasSQ := resolvedMap["sending_queue"]; hasSQ && sqVal != nil {
			var rawSQNode any
			if rawMap, ok := rawForScrub.(map[string]any); ok && rawMap != nil {
				rawSQNode = rawMap["sending_queue"]
			}
			if _, stErr := normalizeSendingQueueStorageWithConfmap(rawSQNode, sqVal, diagKey, bodyFromEnv, lookupEnv); stErr != nil {
				return stErr
			}
			bqCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
			if !ok {
				return errors.New("unexpected exporter config type")
			}
			if err := confmap.NewFromStringMap(map[string]any{"sending_queue": sqVal}).Unmarshal(bqCfg); err != nil {
				return fmt.Errorf("decoding collector exporter %q config: %w", diagKey, scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawForScrub, resolvedMap, err, bodyFromEnv, lookupEnv))
			}
			applyConfmapNullSizersToQueue(&bqCfg.QueueSettings, sqVal, sqNullSizers)
			if q := bqCfg.QueueSettings.Get(); q != nil {
				if err := confmap.Validate(q); err != nil {
					return fmt.Errorf("validating collector exporter %q sending_queue: %w", diagKey, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"sending_queue"}, rawForScrub, resolvedMap, err, bodyFromEnv, lookupEnv))
				}
			}
		}
		if err := dbgCfg.Validate(); err != nil {
			return fmt.Errorf("validating collector exporter %q config: %w", diagKey, err)
		}
	case "file":
		fileCfg := fileExporterConfig{
			FormatType:    "json",
			FlushInterval: time.Second,
		}
		if gbVal, hasGB := resolvedMap["group_by"]; hasGB && gbVal != nil {
			fileCfg.GroupBy = &fileExporterGroupByConfig{
				ResourceAttribute: "fileexporter.path_segment",
				MaxOpenFiles:      100,
			}
		}
		if err := decodeConf.Unmarshal(&fileCfg); err != nil {
			return fmt.Errorf("decoding collector exporter %q config: %w", diagKey, scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawForScrub, resolvedMap, err, bodyFromEnv, lookupEnv))
		}
		if err := fileCfg.Validate(); err != nil {
			return fmt.Errorf("validating collector exporter %q config: %w", diagKey, err)
		}
	}
	return nil
}

func escapeConfmapDollarsInYAMLValue(v any) any {
	switch tv := v.(type) {
	case string:
		return escapeCollectorConfmapDollars(tv)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = escapeConfmapDollarsInYAMLValue(elem)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = escapeConfmapDollarsInYAMLValue(val)
		}
		return out
	default:
		return v
	}
}

func isOTLPComponentID(id string) bool {
	return id == "otlp" || strings.HasPrefix(id, "otlp/")
}

func isHealthCheckComponentID(id string) bool {
	return id == "health_check" || strings.HasPrefix(id, "health_check/")
}

func isFileStorageComponentID(id string) bool {
	return id == "file_storage" || strings.HasPrefix(id, "file_storage/")
}

func sanitizeExtensionDirName(id string) string {
	if id == "" {
		return "_empty"
	}
	var b strings.Builder
	b.Grow(len(id) * 2)
	for i := 0; i < len(id); i++ {
		c := id[i]
		// Percent-encode uppercase ASCII as well so distinct extension IDs like
		// file_storage/A and file_storage/a never share a directory on
		// case-insensitive filesystems.
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			_, _ = fmt.Fprintf(&b, "_%02x", c)
		}
	}
	return b.String()
}

func signalTableSchema(signal string) *storagepb.TableSchema {
	switch signal {
	case "traces":
		return schema.SpansTableSchema()
	case "metrics":
		return schema.MetricsTableSchema()
	default:
		return schema.LogsTableSchema()
	}
}

func rejectCollectorHealthCheckTLS(hc map[string]any, extID string, lookupEnv func(string) (string, bool)) error {
	rawTLS, hasTLS := hc["tls"]
	if !hasTLS || rawTLS == nil {
		return nil
	}
	if tlsStr, isStr := rawTLS.(string); isStr && hasUnescapedConfmapInterpolation(tlsStr) {
		resolvedTLS, rErr := resolveCollectorEnvYAMLValueWithOptions(tlsStr, "extensions."+extID+".tls", lookupEnv, true)
		if rErr != nil {
			return fmt.Errorf("resolving collector extension %q tls: %w", extID, rErr)
		}
		if resolvedTLS == nil {
			return nil
		}
		if s, ok := resolvedTLS.(string); ok && strings.TrimSpace(s) == "" {
			return nil
		}
	}
	return fmt.Errorf("collector extension %q configures tls, which is not supported by plaintext loopback health probes", extID)
}

func countActiveSignalOTLPReceivers(rawYAML []byte, signal string) int {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil || len(doc) == 0 {
		return 1
	}
	if signal == "" {
		signal = "logs"
	}
	svc, _ := doc["service"].(map[string]any)
	pipelines, _ := svc["pipelines"].(map[string]any)
	var matched []string
	for k := range pipelines {
		if k == signal || strings.HasPrefix(k, signal+"/") {
			matched = append(matched, k)
		}
	}
	if len(matched) != 1 {
		return 1
	}
	pipe, _ := pipelines[matched[0]].(map[string]any)
	recvIDs, err := extractYAMLStringSlice(pipe["receivers"])
	if err != nil || len(recvIDs) == 0 {
		return 1
	}
	return len(recvIDs)
}

func formatCollectorExitErr(prefix string, waitErr error, diag *boundedDiagBuffer) error {
	var diagStr string
	if diag != nil {
		diagStr = diag.String()
	}
	if waitErr == nil {
		return fmt.Errorf("%s (exit status 0): %s", prefix, diagStr)
	}
	return fmt.Errorf("%s (%w): %s", prefix, waitErr, diagStr)
}

var collectorTableIDPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func rewriteBigQueryExporterMapWithLookup(bq map[string]any, exporterID, signal string, cfg RunnerConfig, ep collectorEndpointOverride, meta *collectorRewriteMeta, lookupEnv func(string) (string, bool)) error {
	if lookupEnv == nil {
		lookupEnv = collectorEnvLookup(cfg.MaxProcs)
	}
	exporterPath := "exporters." + exporterID
	bq["project"] = cfg.ProjectID
	bq["dataset"] = cfg.DatasetID
	bq["location"] = cfg.Location

	sigMap, err := ensureInlineYAMLSubmap(bq, signal, exporterPath+"."+signal)
	if err != nil {
		return err
	}
	var (
		effectiveTable   string
		hasExplicitTable bool
	)
	if rawTable, exists := sigMap["table"]; exists {
		// Match exporter Config.Validate() strictly: explicit blank or null table under
		// the active signal is a hard error instead of falling back to the default table.
		if rawTable == nil {
			return fmt.Errorf("collector exporter %s.table must not be empty", signal)
		}
		rawStr, ok := rawTable.(string)
		if !ok {
			return fmt.Errorf("collector exporter %s.table must be a string, got %T", signal, rawTable)
		}
		hasExplicitTable = true
		hasInterpolatedTable := meta.activeExporterBodyEnvSourced || hasUnescapedConfmapInterpolation(rawStr)
		resolvedTable, resErr := resolveCollectorEnvStringWithOptions(rawStr, lookupEnv, hasInterpolatedTable)
		if resErr != nil {
			return fmt.Errorf("resolving collector exporter %s.table: %w", signal, resErr)
		}
		effectiveTable = strings.TrimSpace(resolvedTable)
		if effectiveTable == "" {
			if hasInterpolatedTable {
				return fmt.Errorf("collector exporter %s.table resolved to an empty table name", signal)
			}
			return fmt.Errorf("collector exporter %s.table %q resolved to an empty table name", signal, rawStr)
		}
		if !collectorTableIDPattern.MatchString(effectiveTable) {
			if hasInterpolatedTable {
				return fmt.Errorf("collector exporter %s.table must contain only letters, numbers and underscores", signal)
			}
			return fmt.Errorf("collector exporter %s.table %q (%q) must contain only letters, numbers and underscores", signal, effectiveTable, rawStr)
		}
	}
	if !hasExplicitTable {
		effectiveTable = collectorTargetTable(signal)
		sigMap["table"] = effectiveTable
	}
	meta.effectiveTable = effectiveTable

	writeCfg, err := ensureInlineYAMLSubmap(bq, "write", exporterPath+".write")
	if err != nil {
		return err
	}
	if cfg.StreamPoolSize > 0 {
		writeCfg["stream_pool_size"] = cfg.StreamPoolSize
	}
	if cfg.ConnectionPoolSize > 0 {
		writeCfg["connection_pool_size"] = cfg.ConnectionPoolSize
	}
	if cfg.MaxInflightRequests > 0 {
		writeCfg["max_inflight_requests"] = cfg.MaxInflightRequests
	}
	if cfg.MaxRequestBytes > 0 {
		writeCfg["max_request_bytes"] = cfg.MaxRequestBytes
	}
	if cfg.Compression != "" {
		writeCfg["compression"] = cfg.Compression
	}

	bpMap, err := optionalInlineYAMLSubmap(writeCfg, "backpressure", exporterPath+".write.backpressure")
	if err != nil {
		return err
	}
	var yamlBackpressure bool
	if bpMap != nil {
		yamlBackpressure, err = resolveCollectorYAMLBoolWithLookupWithOptions(bpMap["enabled"], exporterPath+".write.backpressure.enabled", lookupEnv, meta.activeExporterBodyEnvSourced)
		if err != nil {
			return err
		}
	}
	if cfg.Backpressure {
		bp, bpErr := ensureInlineYAMLSubmap(writeCfg, "backpressure", exporterPath+".write.backpressure")
		if bpErr != nil {
			return bpErr
		}
		bp["enabled"] = true
		if cfg.SimulateAckDelay > 0 {
			lt := max(time.Millisecond, cfg.SimulateAckDelay/2)
			bp["latency_threshold"] = lt.String()
		}
	}
	meta.effectiveBackpressure = cfg.Backpressure || yamlBackpressure

	writeMask := inspectCollectorWriteInterpMaskWithForce(writeCfg, meta.activeExporterBodyEnvSourced)
	resolvedWriteAny, err := resolveCollectorEnvYAMLValueWithOptions(writeCfg, exporterPath+".write", lookupEnv, true)
	if err != nil {
		return err
	}
	resolvedWriteRaw, err := normalizeNestedMapsToStringKeys(resolvedWriteAny)
	if err != nil {
		return err
	}
	resolvedWriteMap, _ := resolvedWriteRaw.(map[string]any)
	defaultExpCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
	if !ok {
		return errors.New("unexpected exporter config type")
	}
	if resolvedWriteMap != nil {
		if err := confmap.NewFromStringMap(resolvedWriteMap).Unmarshal(&defaultExpCfg.Write); err != nil {
			return fmt.Errorf("decoding collector exporter %q write config: %w", exporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"write"}, writeCfg, resolvedWriteMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
		}
	}
	if err := validateCollectorWriteLimits(defaultExpCfg.Write, writeMask); err != nil {
		return fmt.Errorf("validating collector exporter %q write config: %w", exporterID, err)
	}
	meta.effectiveStreamPoolSize = defaultExpCfg.Write.StreamPoolSize
	meta.effectiveConnectionPoolSize = defaultExpCfg.Write.ConnectionPoolSize
	meta.effectiveMaxInflightRequests = defaultExpCfg.Write.MaxInflightRequests
	meta.effectiveMaxRequestBytes = defaultExpCfg.Write.MaxRequestBytes

	if _, err := optionalInlineYAMLSubmap(bq, "retry_on_failure", exporterPath+".retry_on_failure"); err != nil {
		return err
	}
	if ep.useBQFake && (cfg.SimulateThrottleEvery > 0 || cfg.SimulateAckDelay > 0) {
		retryCfg, rErr := ensureInlineYAMLSubmap(bq, "retry_on_failure", exporterPath+".retry_on_failure")
		if rErr != nil {
			return rErr
		}
		retryCfg["enabled"] = true
		retryCfg["initial_interval"] = "10ms"
		retryCfg["max_interval"] = "50ms"
	}

	redMap, err := optionalInlineYAMLSubmap(bq, "redaction", exporterPath+".redaction")
	if err != nil {
		return err
	}
	var (
		yamlRedaction    bool
		existingPatterns []string
		hasUserPatterns  bool
	)
	if redMap != nil {
		yamlRedaction, err = resolveCollectorYAMLBoolWithLookupWithOptions(redMap["enabled"], exporterPath+".redaction.enabled", lookupEnv, meta.activeExporterBodyEnvSourced)
		if err != nil {
			return err
		}
		if rawPatterns, hasPatterns := redMap["blocked_value_patterns"]; hasPatterns && rawPatterns != nil {
			parsed, pErr := resolveAndValidateCollectorBlockedValuePatterns(rawPatterns, exporterPath, lookupEnv)
			if pErr != nil {
				return pErr
			}
			existingPatterns = parsed
			hasUserPatterns = true
		}
	}
	if cfg.Redaction {
		red, redErr := ensureInlineYAMLSubmap(bq, "redaction", exporterPath+".redaction")
		if redErr != nil {
			return redErr
		}
		red["enabled"] = true
		red["redact_log_body"] = true
		seen := make(map[string]struct{}, len(existingPatterns)+len(blockedSecretPatterns))
		mergedRaw := make([]string, 0, len(existingPatterns)+len(blockedSecretPatterns))
		mergedYAML := make([]any, 0, len(existingPatterns)+len(blockedSecretPatterns))
		appendPattern := func(p string) {
			if _, dup := seen[p]; dup {
				return
			}
			seen[p] = struct{}{}
			mergedRaw = append(mergedRaw, p)
			mergedYAML = append(mergedYAML, escapeCollectorConfmapDollars(p))
		}
		for _, p := range existingPatterns {
			appendPattern(p)
		}
		for _, p := range blockedSecretPatterns {
			appendPattern(p)
		}
		if err := validateRedactedValuePatternCombination(mergedRaw, exporterPath); err != nil {
			return err
		}
		red["blocked_value_patterns"] = mergedYAML
	} else if hasUserPatterns {
		escaped := make([]any, len(existingPatterns))
		for i, p := range existingPatterns {
			escaped[i] = escapeCollectorConfmapDollars(p)
		}
		redMap["blocked_value_patterns"] = escaped
	}
	meta.effectiveRedaction = cfg.Redaction || yamlRedaction
	if rawRed, hasRed := bq["redaction"].(map[string]any); hasRed && rawRed != nil {
		if resolvedRedAny, resErr := resolveCollectorEnvYAMLValueWithOptions(rawRed, exporterPath+".redaction", lookupEnv, true); resErr == nil {
			if resolvedRedMap, isMap := resolvedRedAny.(map[string]any); isMap && resolvedRedMap != nil {
				if err := confmap.NewFromStringMap(resolvedRedMap).Unmarshal(&defaultExpCfg.Redaction); err == nil {
					meta.effectiveRedactionConfig = defaultExpCfg.Redaction
					meta.effectiveRedaction = defaultExpCfg.Redaction.Enabled
				}
			}
		}
	}

	if cfg.OffloadGCSBucket != "" {
		off, offErr := ensureInlineYAMLSubmap(bq, "offload", exporterPath+".offload")
		if offErr != nil {
			return offErr
		}
		off["enabled"] = true
		off["bucket"] = cfg.OffloadGCSBucket
		off["min_bytes"] = cfg.OffloadThresholdBytes
	}
	offMap, err := optionalInlineYAMLSubmap(bq, "offload", exporterPath+".offload")
	if err != nil {
		return err
	}
	if offMap != nil {
		offEnabled, offBoolErr := resolveCollectorYAMLBoolWithLookupWithOptions(offMap["enabled"], exporterPath+".offload.enabled", lookupEnv, meta.activeExporterBodyEnvSourced)
		if offBoolErr != nil {
			return offBoolErr
		}
		if ep.useBQFake && offEnabled {
			return errors.New("collector offload.enabled requires --collector-allow-live (payload offload writes to live Cloud Storage)")
		}
	}
	if ep.useBQFake {
		bq["offload"] = map[string]any{"enabled": false}
	}

	quarantineMap, err := optionalInlineYAMLSubmap(bq, "quarantine", exporterPath+".quarantine")
	if err != nil {
		return err
	}
	if quarantineMap != nil {
		if _, err := resolveCollectorYAMLBoolWithLookupWithOptions(quarantineMap["enabled"], exporterPath+".quarantine.enabled", lookupEnv, meta.activeExporterBodyEnvSourced); err != nil {
			return err
		}
	}

	if ep.useBQFake {
		bq["endpoint"] = map[string]any{
			"url":                    ep.fakeGRPCURL,
			"admin_url":              ep.fakeRESTURL,
			"insecure":               true,
			"without_authentication": true,
		}
		meta.effectiveEndpoint = bigqueryexporter.EndpointConfig{
			URL:                   ep.fakeGRPCURL,
			AdminURL:              ep.fakeRESTURL,
			Insecure:              true,
			WithoutAuthentication: true,
		}
		delete(bq, "credentials")
		bq["auto_create"] = map[string]any{
			"dataset":         false,
			"tables":          false,
			"companion_views": false,
			"search_indexes":  false,
		}
	} else {
		epMap, epErr := optionalInlineYAMLSubmap(bq, "endpoint", exporterPath+".endpoint")
		if epErr != nil {
			return epErr
		}
		if epMap != nil {
			var rawEP bigqueryexporter.EndpointConfig
			if s, ok := epMap["url"].(string); ok {
				rawEP.URL = s
			}
			if s, ok := epMap["admin_url"].(string); ok {
				rawEP.AdminURL = s
			}
			meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, collectEndpointURLSecrets(rawEP)...)
			resolvedEPAny, resErr := resolveCollectorEnvYAMLValueWithOptions(epMap, exporterPath+".endpoint", lookupEnv, true)
			if resErr != nil {
				return resErr
			}
			resolvedEPMap, _ := resolvedEPAny.(map[string]any)
			if resolvedEPMap != nil {
				if err := decodeCollectorEndpointMap(exporterID, exporterPath, resolvedEPMap, &defaultExpCfg.Endpoint, meta.activeExporterBodyEnvSourced); err != nil {
					return err
				}
			}
			meta.effectiveEndpoint = defaultExpCfg.Endpoint
		}
		credMap, credErr := optionalInlineYAMLSubmap(bq, "credentials", exporterPath+".credentials")
		if credErr != nil {
			return credErr
		}
		if credMap != nil {
			resolvedCredAny, resCredErr := resolveCollectorEnvYAMLValueWithOptions(credMap, exporterPath+".credentials", lookupEnv, true)
			if resCredErr != nil {
				return resCredErr
			}
			resolvedCredMap, _ := resolvedCredAny.(map[string]any)
			if resolvedCredMap != nil {
				if err := decodeCollectorCredentialsMap(exporterID, exporterPath, resolvedCredMap, &defaultExpCfg.Credentials, meta.activeExporterBodyEnvSourced); err != nil {
					return err
				}
			}
			meta.effectiveCredentials = defaultExpCfg.Credentials
		}
		parentProvisionsTables := cfg.EphemeralDataset && meta.effectiveEndpoint.WithoutAuthentication
		bq["auto_create"] = map[string]any{
			"dataset":         false,
			"tables":          cfg.EphemeralDataset && !parentProvisionsTables,
			"companion_views": cfg.EphemeralDataset && !parentProvisionsTables,
			"search_indexes":  false,
		}
		if cfg.EphemeralDataset {
			quarantine, qErr := ensureInlineYAMLSubmap(bq, "quarantine", exporterPath+".quarantine")
			if qErr != nil {
				return qErr
			}
			quarantine["enabled"] = true
		}

		collectCredentialMapSecrets := func(m map[string]any) {
			for _, k := range []string{"file", "json", "impersonate_service_account", "quota_project"} {
				if s, ok := m[k].(string); ok && s != "" {
					meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, s)
				}
			}
			if dels, err := extractYAMLStringSlice(m["impersonate_delegates"]); err == nil {
				for _, d := range dels {
					if d != "" {
						meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, d)
					}
				}
			}
		}
		if rawCredMap, ok := bq["credentials"].(map[string]any); ok && rawCredMap != nil {
			collectCredentialMapSecrets(rawCredMap)
			if resolvedAny, resErr := resolveCollectorEnvYAMLValueWithOptions(rawCredMap, exporterPath+".credentials", lookupEnv, true); resErr == nil {
				if resolvedMap, isMap := resolvedAny.(map[string]any); isMap && resolvedMap != nil {
					collectCredentialMapSecrets(resolvedMap)
				}
			}
		}
		if adcPath, ok := lookupEnv("GOOGLE_APPLICATION_CREDENTIALS"); ok && strings.TrimSpace(adcPath) != "" {
			meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, adcPath)
		}
		if adcEnv := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS"); strings.TrimSpace(adcEnv) != "" {
			meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, adcEnv)
		}
	}
	return nil
}

type collectorWriteInterpMask struct {
	streamPoolSize      bool
	connectionPoolSize  bool
	maxInflightRequests bool
	maxRequestBytes     bool
	compression         bool
}

func inspectCollectorWriteInterpMaskWithForce(rawWrite map[string]any, forceAll bool) collectorWriteInterpMask {
	if forceAll {
		return collectorWriteInterpMask{
			streamPoolSize:      true,
			connectionPoolSize:  true,
			maxInflightRequests: true,
			maxRequestBytes:     true,
			compression:         true,
		}
	}
	return inspectCollectorWriteInterpMask(rawWrite)
}

func inspectCollectorWriteInterpMask(rawWrite map[string]any) collectorWriteInterpMask {
	var mask collectorWriteInterpMask
	if rawWrite == nil {
		return mask
	}
	hasEnvRef := func(key string) bool {
		s, ok := rawWrite[key].(string)
		return ok && hasUnescapedConfmapInterpolation(s)
	}
	mask.streamPoolSize = hasEnvRef("stream_pool_size")
	mask.connectionPoolSize = hasEnvRef("connection_pool_size")
	mask.maxInflightRequests = hasEnvRef("max_inflight_requests")
	mask.maxRequestBytes = hasEnvRef("max_request_bytes")
	mask.compression = hasEnvRef("compression")
	return mask
}

type interpolatedFieldRedaction struct {
	parts        []string
	fieldPath    string
	leafKey      string
	replacements []string
	isMapKey     bool
}

type invalidKeyACNode struct {
	termSegs int
	fail     *invalidKeyACNode
	dictFail *invalidKeyACNode
	children map[string]*invalidKeyACNode
}

type newlineInvalidKeyEntry struct {
	lines []string
}

type interpolatedInvalidKeyGroup struct {
	parts                []string
	keySet               map[string]struct{}
	multiAC              *invalidKeyACNode
	maxCommaSpan         int
	newlineEntries       []newlineInvalidKeyEntry
	bridgeNewlineEntries []newlineInvalidKeyEntry
	maxKeyNewlines       int
}

var bigQueryConfigTopLevelSections = map[string]struct{}{
	"auto_create":      {},
	"credentials":      {},
	"dataset":          {},
	"endpoint":         {},
	"kms_key_name":     {},
	"labels":           {},
	"limits":           {},
	"location":         {},
	"logs":             {},
	"metrics":          {},
	"offload":          {},
	"project":          {},
	"quarantine":       {},
	"redaction":        {},
	"retry_on_failure": {},
	"sending_queue":    {},
	"timeout":          {},
	"traces":           {},
	"write":            {},
}

func newPairAdder(pairs *[]string, seen map[string]struct{}) func(string, string) {
	return func(target, replacement string) {
		if target == "" {
			return
		}
		if _, dup := seen[target]; dup {
			return
		}
		seen[target] = struct{}{}
		*pairs = append(*pairs, target, replacement)
	}
}

func appendNumericErrorRedactions(formatted, rawTrimmed string, addPair func(string, string)) {
	for _, tok := range []string{formatted, rawTrimmed} {
		if tok == "" {
			continue
		}
		addPair("("+tok+")", "([REDACTED])")
		addPair("got "+tok, "got [REDACTED]")
		addPair("found "+tok, "found [REDACTED]")
		addPair("'"+tok+"'", "'[REDACTED]'")
	}
}

func appendFloatNumericRedactions(f float64, formatted, rawTrimmed string, addPair func(string, string)) {
	appendNumericErrorRedactions(formatted, rawTrimmed, addPair)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return
	}
	trunc := math.Trunc(f)
	// float64(math.MaxInt64) rounds up to 2^63, which overflows int64 on conversion.
	const minInt64Float = -0x1p63
	const maxInt64FloatExclusive = 0x1p63
	if trunc >= minInt64Float && trunc < maxInt64FloatExclusive {
		appendNumericErrorRedactions(strconv.FormatInt(int64(trunc), 10), "", addPair)
	}
}

func appendFormattedScalarTokens(s string, addPair func(string, string)) {
	if s == "" {
		return
	}
	addPair(strconv.Quote(s), "[REDACTED]")
	addPair("'"+s+"'", "'[REDACTED]'")
	addPair("("+s+")", "([REDACTED])")
	addPair("got "+s, "got [REDACTED]")
	addPair("found "+s, "found [REDACTED]")
}

func appendResolvedScalarRedactions(resolvedNode any, addPair func(string, string)) {
	switch rv := resolvedNode.(type) {
	case nil:
		appendFormattedScalarTokens("<nil>", addPair)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(rv)) {
			appendResolvedScalarRedactions(rv[k], addPair)
		}
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(rv)
		for _, item := range items {
			appendResolvedScalarRedactions(item.val, addPair)
		}
	case []any:
		for _, elem := range rv {
			appendResolvedScalarRedactions(elem, addPair)
		}
	case []string:
		for _, elem := range rv {
			appendResolvedScalarRedactions(elem, addPair)
		}
	case string:
		addQuotedForms := func(tok string) {
			if tok == "" {
				return
			}
			addPair(strconv.Quote(tok), "[REDACTED]")
			addPair("'"+tok+"'", "'[REDACTED]'")
			if strings.ContainsAny(tok, "\r\n") {
				// Go's time.ParseDuration quotes strings with raw newlines/CRs rather
				// than backslash escapes, so register raw-quoted tokens for multiline scrubbing.
				addPair(`"`+tok+`"`, "[REDACTED]")
			}
		}
		addStringVariants := func(s string) {
			addQuotedForms(s)
			if trimmedTok := strings.TrimSpace(s); trimmedTok != "" && trimmedTok != s {
				addQuotedForms(trimmedTok)
			}
			if lowerTok := strings.ToLower(s); lowerTok != s {
				addQuotedForms(lowerTok)
				if trimmedLower := strings.TrimSpace(lowerTok); trimmedLower != "" && trimmedLower != lowerTok {
					addQuotedForms(trimmedLower)
				}
			}
		}
		addStringVariants(rv)
		if beforeSlash, afterSlash, hasSlash := strings.Cut(rv, "/"); hasSlash {
			// Register component.ID UnmarshalText type/name segments (e.g.
			// "'encoding' in \"route alpha\" id: invalid character(s) in name \"route alpha\"").
			addStringVariants(beforeSlash)
			addStringVariants(afterSlash)
		}
		trimmed := strings.TrimSpace(rv)
		if trimmed == "" {
			return
		}
		if d, err := time.ParseDuration(trimmed); err == nil {
			ds := d.String()
			addPair("("+ds+")", "([REDACTED])")
			addPair("got "+ds, "got [REDACTED]")
			addPair("found "+ds, "found [REDACTED]")
			appendNumericErrorRedactions(strconv.FormatInt(int64(d), 10), "", addPair)
		}
		if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			appendNumericErrorRedactions(strconv.FormatInt(n, 10), trimmed, addPair)
		} else if u, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
			appendNumericErrorRedactions(strconv.FormatUint(u, 10), trimmed, addPair)
		} else if f, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			appendFloatNumericRedactions(f, strconv.FormatFloat(f, 'g', -1, 64), trimmed, addPair)
		}
	case int, int32, int64, uint, uint32, uint64:
		appendNumericErrorRedactions(fmt.Sprint(rv), "", addPair)
	case float32:
		appendFloatNumericRedactions(float64(rv), fmt.Sprint(rv), "", addPair)
	case float64:
		appendFloatNumericRedactions(rv, fmt.Sprint(rv), "", addPair)
	case bool:
		addPair("("+strconv.FormatBool(rv)+")", "([REDACTED])")
	case time.Time:
		appendFormattedScalarTokens(rv.String(), addPair)
	default:
		appendFormattedScalarTokens(fmt.Sprint(rv), addPair)
	}
}

func normalizeSliceAny(v any) ([]any, bool) {
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out, true
	default:
		return nil, false
	}
}

type yamlAnyKeyEntry struct {
	rawKey  any
	strKey  string
	typeStr string
	val     any
}

func sortedAnyYAMLMapEntries(m map[any]any) ([]yamlAnyKeyEntry, error) {
	items := make([]yamlAnyKeyEntry, 0, len(m))
	for k, val := range m {
		items = append(items, yamlAnyKeyEntry{
			rawKey:  k,
			strKey:  fmt.Sprint(k),
			typeStr: fmt.Sprintf("%T", k),
			val:     val,
		})
	}
	slices.SortFunc(items, func(a, b yamlAnyKeyEntry) int {
		if c := strings.Compare(a.strKey, b.strKey); c != 0 {
			return c
		}
		if c := strings.Compare(a.typeStr, b.typeStr); c != 0 {
			return c
		}
		return strings.Compare(fmt.Sprintf("%v", a.val), fmt.Sprintf("%v", b.val))
	})
	return items, nil
}

// rejectCollidingYAMLMapKeys walks v deterministically and fails closed if any
// map[any]any contains distinct keys whose string representations collide (for
// example int(1) and float64(1.0), or multiple NaN keys). Errors are value-free.
func rejectCollidingYAMLMapKeys(v any, pathDesc string, includeChildPaths bool) error {
	switch tv := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(tv)) {
			childPath := pathDesc
			if includeChildPaths && !hasUnescapedConfmapInterpolation(k) {
				if childPath == "" {
					childPath = k
				} else {
					childPath += "." + k
				}
			}
			if err := rejectCollidingYAMLMapKeys(tv[k], childPath, includeChildPaths); err != nil {
				return err
			}
		}
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(tv)
		seen := make(map[string]struct{}, len(items))
		for _, item := range items {
			if _, dup := seen[item.strKey]; dup {
				if pathDesc != "" && pathDesc != "collector YAML config" {
					return fmt.Errorf("collector config at %s contains ambiguous duplicate map keys", pathDesc)
				}
				return errors.New("collector YAML config contains ambiguous duplicate map keys")
			}
			seen[item.strKey] = struct{}{}
		}
		for _, item := range items {
			childPath := pathDesc
			if includeChildPaths && !hasUnescapedConfmapInterpolation(item.strKey) {
				if childPath == "" {
					childPath = item.strKey
				} else {
					childPath += "." + item.strKey
				}
			}
			if err := rejectCollidingYAMLMapKeys(item.val, childPath, includeChildPaths); err != nil {
				return err
			}
		}
	case []any:
		for idx, elem := range tv {
			childPath := pathDesc
			if includeChildPaths {
				childPath = fmt.Sprintf("%s[%d]", pathDesc, idx)
			}
			if err := rejectCollidingYAMLMapKeys(elem, childPath, includeChildPaths); err != nil {
				return err
			}
		}
	}
	return nil
}

func normalizeMapStringAny(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			strKey := fmt.Sprint(k)
			if _, dup := out[strKey]; dup {
				// Never silently collapse colliding non-string YAML keys.
				return nil, false
			}
			out[strKey] = val
		}
		return out, true
	default:
		return nil, false
	}
}

func containsInterpolation(node any) bool {
	if node == nil {
		return false
	}
	if s, ok := node.(string); ok {
		return hasUnescapedConfmapInterpolation(s)
	}
	if sl, ok := normalizeSliceAny(node); ok {
		return slices.ContainsFunc(sl, containsInterpolation)
	}
	switch mp := node.(type) {
	case map[string]any:
		for k, v := range mp {
			if hasUnescapedConfmapInterpolation(k) || containsInterpolation(v) {
				return true
			}
		}
	case map[any]any:
		for k, v := range mp {
			if hasUnescapedConfmapInterpolation(fmt.Sprint(k)) || containsInterpolation(v) {
				return true
			}
		}
	}
	return false
}

func addInterpolatedEntry(pathParts []string, entries *[]interpolatedFieldRedaction, isMapKey bool, collect func(func(string, string))) {
	var pairs []string
	if collect != nil {
		seen := make(map[string]struct{})
		collect(newPairAdder(&pairs, seen))
	}
	if len(pairs) == 0 {
		return
	}
	var parts []string
	var fieldPath, leafKey string
	if len(pathParts) > 0 {
		parts = slices.Clone(pathParts)
		fieldPath = strings.Join(parts, ".")
		leafKey = parts[len(parts)-1]
	}
	*entries = append(*entries, interpolatedFieldRedaction{
		parts:        parts,
		fieldPath:    fieldPath,
		leafKey:      leafKey,
		replacements: pairs,
		isMapKey:     isMapKey,
	})
}

func appendMapKeySegments(key string, dst []string) []string {
	dst = append(dst, key)
	if strings.Contains(key, "::") {
		for _, seg := range appendNonEmptyConfmapSegments(nil, key) {
			if seg != "" && seg != key {
				dst = append(dst, seg)
			}
		}
	}
	return dst
}

func appendMapKeyBracketEntry(pathParts []string, mapKey string, entries *[]interpolatedFieldRedaction) {
	if mapKey == "" {
		return
	}
	parentPath := strings.Join(pathParts, ".")
	childParts := append(slices.Clone(pathParts), mapKey)
	keyForms := appendMapKeySegments(mapKey, nil)
	addInterpolatedEntry(childParts, entries, true, func(addPair func(string, string)) {
		for _, ik := range keyForms {
			if parentPath != "" {
				addPair(parentPath+"["+ik+"]", parentPath+"[[REDACTED]]")
			}
			addPair("["+ik+"]", "[[REDACTED]]")
			addPair(strconv.Quote(ik), "[REDACTED]")
			addPair("'"+ik+"'", "'[REDACTED]'")
		}
	})
}

func buildInvalidKeyACFailLinks(root *invalidKeyACNode) {
	if root == nil || len(root.children) == 0 {
		return
	}
	queue := make([]*invalidKeyACNode, 0, len(root.children))
	for _, seg := range slices.Sorted(maps.Keys(root.children)) {
		child := root.children[seg]
		child.fail = root
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for _, seg := range slices.Sorted(maps.Keys(u.children)) {
			v := u.children[seg]
			f := u.fail
			for f != nil && f.children[seg] == nil {
				f = f.fail
			}
			if f == nil {
				v.fail = root
			} else {
				v.fail = f.children[seg]
			}
			if v.fail.termSegs > 0 {
				v.dictFail = v.fail
			} else {
				v.dictFail = v.fail.dictFail
			}
			queue = append(queue, v)
		}
	}
}

func appendInvalidKeyGroup(pathParts []string, keys []string, groups *[]interpolatedInvalidKeyGroup) {
	appendInvalidKeyGroupWithBridgeKeys(pathParts, keys, nil, groups)
}

func appendInvalidKeyGroupWithBridgeKeys(pathParts []string, keys, bridgeKeys []string, groups *[]interpolatedInvalidKeyGroup) {
	if len(keys) == 0 {
		return
	}
	keySet := make(map[string]struct{}, len(keys))
	var multiAC *invalidKeyACNode
	maxCommaSpan := 1
	var newlineKeys []string
	maxKeyNewlines := 0
	for _, k := range keys {
		if k == "" {
			continue
		}
		if _, dup := keySet[k]; dup {
			continue
		}
		keySet[k] = struct{}{}
		if strings.Contains(k, ", ") {
			segCount := strings.Count(k, ", ") + 1
			maxCommaSpan = max(maxCommaSpan, segCount)
			if multiAC == nil {
				multiAC = &invalidKeyACNode{}
			}
			node := multiAC
			for seg := range strings.SplitSeq(k, ", ") {
				if node.children == nil {
					node.children = make(map[string]*invalidKeyACNode)
				}
				child := node.children[seg]
				if child == nil {
					child = &invalidKeyACNode{}
					node.children[seg] = child
				}
				node = child
			}
			node.termSegs = segCount
		}
		if strings.ContainsRune(k, '\n') {
			newlineKeys = append(newlineKeys, k)
			maxKeyNewlines = max(maxKeyNewlines, strings.Count(k, "\n"))
		}
	}
	if len(keySet) == 0 {
		return
	}
	var bridgeNewlineKeys []string
	var bridgeSeen map[string]struct{}
	for _, bk := range bridgeKeys {
		if bk == "" || !strings.ContainsRune(bk, '\n') {
			continue
		}
		if _, isSecret := keySet[bk]; isSecret {
			continue
		}
		if bridgeSeen == nil {
			bridgeSeen = make(map[string]struct{})
		}
		if _, dup := bridgeSeen[bk]; dup {
			continue
		}
		bridgeSeen[bk] = struct{}{}
		bridgeNewlineKeys = append(bridgeNewlineKeys, bk)
		maxKeyNewlines = max(maxKeyNewlines, strings.Count(bk, "\n"))
	}
	buildInvalidKeyACFailLinks(multiAC)
	newlineEntries := make([]newlineInvalidKeyEntry, len(newlineKeys))
	for i, nk := range newlineKeys {
		newlineEntries[i] = newlineInvalidKeyEntry{lines: strings.Split(nk, "\n")}
	}
	bridgeNewlineEntries := make([]newlineInvalidKeyEntry, len(bridgeNewlineKeys))
	for i, bk := range bridgeNewlineKeys {
		bridgeNewlineEntries[i] = newlineInvalidKeyEntry{lines: strings.Split(bk, "\n")}
	}
	*groups = append(*groups, interpolatedInvalidKeyGroup{
		parts:                slices.Clone(pathParts),
		keySet:               keySet,
		multiAC:              multiAC,
		maxCommaSpan:         maxCommaSpan,
		newlineEntries:       newlineEntries,
		bridgeNewlineEntries: bridgeNewlineEntries,
		maxKeyNewlines:       maxKeyNewlines,
	})
}

func normalizeNestedMapsToStringKeys(v any) (any, error) {
	switch tv := v.(type) {
	case map[string]any:
		if tv == nil {
			return nil, nil
		}
		out := make(map[string]any, len(tv))
		for _, k := range slices.Sorted(maps.Keys(tv)) {
			normVal, err := normalizeNestedMapsToStringKeys(tv[k])
			if err != nil {
				return nil, err
			}
			out[k] = normVal
		}
		return out, nil
	case map[any]any:
		if tv == nil {
			return nil, nil
		}
		items, _ := sortedAnyYAMLMapEntries(tv)
		out := make(map[string]any, len(items))
		for _, item := range items {
			if _, dup := out[item.strKey]; dup {
				return nil, errors.New("collector config contains ambiguous duplicate map keys")
			}
			normVal, err := normalizeNestedMapsToStringKeys(item.val)
			if err != nil {
				return nil, err
			}
			out[item.strKey] = normVal
		}
		return out, nil
	case []any:
		if tv == nil {
			return nil, nil
		}
		out := make([]any, len(tv))
		for i, elem := range tv {
			normElem, err := normalizeNestedMapsToStringKeys(elem)
			if err != nil {
				return nil, err
			}
			out[i] = normElem
		}
		return out, nil
	default:
		return v, nil
	}
}

func collectOrderedYAMLMapBuckets(node any) (keys []string, buckets map[string][]any, ok bool) {
	switch m := node.(type) {
	case map[string]any:
		keys = slices.Sorted(maps.Keys(m))
		buckets = make(map[string][]any, len(m))
		for _, k := range keys {
			buckets[k] = []any{m[k]}
		}
		return keys, buckets, true
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(m)
		buckets = make(map[string][]any, len(items))
		for _, item := range items {
			if _, exists := buckets[item.strKey]; !exists {
				keys = append(keys, item.strKey)
			}
			buckets[item.strKey] = append(buckets[item.strKey], item.val)
		}
		return keys, buckets, true
	default:
		return nil, nil, false
	}
}

func appendFormattedContainerRedactions(resolvedNode any, addPair func(string, string)) {
	if resolvedNode == nil {
		return
	}
	cands := []any{resolvedNode}
	if norm, err := normalizeNestedMapsToStringKeys(resolvedNode); err == nil {
		cands = append(cands, norm)
	}
	for _, cand := range cands {
		formatted := fmt.Sprint(cand)
		if formatted == "" {
			continue
		}
		addPair(strconv.Quote(formatted), "[REDACTED]")
		addPair("'"+formatted+"'", "'[REDACTED]'")
	}
}

func isCSVStringToSlicePath(pathParts []string) bool {
	if len(pathParts) == 0 {
		return false
	}
	if slices.Contains(pathParts[:len(pathParts)-1], "labels") {
		return false
	}
	leaf := pathParts[len(pathParts)-1]
	parent := ""
	if len(pathParts) >= 2 {
		parent = pathParts[len(pathParts)-2]
	}
	switch leaf {
	case "clustering":
		return parent == "traces" || parent == "logs" || parent == "metrics"
	case "columns":
		return parent == "search_index"
	case "impersonate_delegates":
		return parent == "credentials"
	case "blocked_keys", "blocked_key_patterns", "blocked_value_patterns":
		return parent == "redaction"
	case "metadata_keys":
		return parent == "partition"
	case "output_paths":
		return true
	default:
		return false
	}
}

func appendSliceStringElemRedactions(s string, addPair func(string, string)) {
	if s == "" {
		return
	}
	addQuotedForms := func(tok string) {
		if tok == "" {
			return
		}
		addPair(strconv.Quote(tok), "[REDACTED]")
		addPair("'"+tok+"'", "'[REDACTED]'")
		if strings.ContainsAny(tok, "\r\n") {
			addPair(`"`+tok+`"`, "[REDACTED]")
		}
	}
	addVariants := func(val string) {
		addQuotedForms(val)
		if trimmedTok := strings.TrimSpace(val); trimmedTok != "" && trimmedTok != val {
			addQuotedForms(trimmedTok)
		}
		if lowerTok := strings.ToLower(val); lowerTok != val {
			addQuotedForms(lowerTok)
			if trimmedLower := strings.TrimSpace(lowerTok); trimmedLower != "" && trimmedLower != lowerTok {
				addQuotedForms(trimmedLower)
			}
		}
	}
	addVariants(s)
	if beforeSlash, afterSlash, hasSlash := strings.Cut(s, "/"); hasSlash {
		addVariants(beforeSlash)
		addVariants(afterSlash)
	}
}

func parseConfmapTemplateParts(raw string) (lits, exprs []string, ok bool) {
	var curLit strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] != '$' {
			curLit.WriteByte(raw[i])
			i++
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '$' {
			curLit.WriteByte('$')
			i += 2
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '{' {
			closeIdx := findMatchingConfmapCloseBrace(raw, i+2)
			if closeIdx < 0 {
				return nil, nil, false
			}
			lits = append(lits, curLit.String())
			curLit.Reset()
			exprs = append(exprs, raw[i:closeIdx+1])
			i = closeIdx + 1
			continue
		}
		curLit.WriteByte('$')
		i++
	}
	lits = append(lits, curLit.String())
	return lits, exprs, true
}

func computeEnvTaintedBytes(rawStr, resolvedStr string, forceAll bool, lookupEnv func(string) (string, bool)) []bool {
	tainted := make([]bool, len(resolvedStr))
	if len(tainted) == 0 {
		return tainted
	}
	fillRange := func(start, end int) {
		for i := max(0, start); i < min(len(tainted), end); i++ {
			tainted[i] = true
		}
	}
	if forceAll {
		fillRange(0, len(tainted))
		return tainted
	}
	lits, exprs, ok := parseConfmapTemplateParts(rawStr)
	if !ok || len(exprs) == 0 {
		if hasUnescapedConfmapInterpolation(rawStr) {
			fillRange(0, len(tainted))
		}
		return tainted
	}
	if lookupEnv != nil {
		pos := 0
		matched := strings.HasPrefix(resolvedStr, lits[0])
		if matched {
			pos = len(lits[0])
			for j, expr := range exprs {
				expVal, err := resolveCollectorEnvStringWithOptions(expr, lookupEnv, true)
				if err != nil || !strings.HasPrefix(resolvedStr[pos:], expVal) ||
					!strings.HasPrefix(resolvedStr[pos+len(expVal):], lits[j+1]) {
					matched = false
					break
				}
				fillRange(pos, pos+len(expVal))
				pos += len(expVal) + len(lits[j+1])
			}
		}
		if matched && pos == len(resolvedStr) {
			return tainted
		}
		clear(tainted)
	}
	if len(exprs) == 1 &&
		strings.HasPrefix(resolvedStr, lits[0]) &&
		strings.HasSuffix(resolvedStr, lits[1]) &&
		len(lits[0])+len(lits[1]) <= len(resolvedStr) {
		fillRange(len(lits[0]), len(resolvedStr)-len(lits[1]))
		return tainted
	}
	startBound := 0
	if strings.HasPrefix(resolvedStr, lits[0]) {
		startBound = len(lits[0])
	}
	endBound := len(resolvedStr)
	if lastLit := lits[len(lits)-1]; lastLit != "" && len(resolvedStr)-startBound >= len(lastLit) && strings.HasSuffix(resolvedStr, lastLit) {
		endBound = len(resolvedStr) - len(lastLit)
	}
	if len(exprs) >= 2 && startBound <= endBound {
		pos := startBound
		var midAnchors [][2]int
		anchorsOK := true
		for j := 1; j < len(lits)-1; j++ {
			mid := lits[j]
			if mid == "" {
				continue
			}
			idx := strings.Index(resolvedStr[pos:endBound], mid)
			if idx < 0 {
				anchorsOK = false
				break
			}
			absIdx := pos + idx
			// Require uniqueness in the remaining window so env content cannot spoof a literal anchor.
			if strings.Contains(resolvedStr[absIdx+1:endBound], mid) {
				anchorsOK = false
				break
			}
			midAnchors = append(midAnchors, [2]int{absIdx, absIdx + len(mid)})
			pos = absIdx + len(mid)
		}
		if anchorsOK {
			cur := startBound
			for _, a := range midAnchors {
				fillRange(cur, a[0])
				cur = a[1]
			}
			fillRange(cur, endBound)
			return tainted
		}
	}
	fillRange(startBound, endBound)
	return tainted
}

func maskTaintedStringRuns(resolvedStr string, tainted []bool) string {
	var b strings.Builder
	b.Grow(len(resolvedStr))
	for i := 0; i < len(resolvedStr); {
		if i < len(tainted) && tainted[i] {
			b.WriteString("[REDACTED]")
			for i < len(resolvedStr) && i < len(tainted) && tainted[i] {
				i++
			}
			continue
		}
		start := i
		for i < len(resolvedStr) && (i >= len(tainted) || !tainted[i]) {
			i++
		}
		b.WriteString(resolvedStr[start:i])
	}
	return b.String()
}

func splitCSVElementsWithEnvMask(rawStr, resolvedStr string, forceAll bool, lookupEnv func(string) (string, bool)) (cols []string, envMask []bool, envMaskedStr string) {
	tainted := computeEnvTaintedBytes(rawStr, resolvedStr, forceAll, lookupEnv)
	envMaskedStr = maskTaintedStringRuns(resolvedStr, tainted)
	pos := 0
	for {
		rel := strings.IndexByte(resolvedStr[pos:], ',')
		var end int
		if rel < 0 {
			end = len(resolvedStr)
		} else {
			end = pos + rel
		}
		cols = append(cols, resolvedStr[pos:end])
		isEnv := false
		for bi := pos; bi < end && bi < len(tainted); bi++ {
			if tainted[bi] {
				isEnv = true
				break
			}
		}
		envMask = append(envMask, isEnv)
		if rel < 0 {
			break
		}
		pos = end + 1
	}
	return cols, envMask, envMaskedStr
}

func appendCSVStringToSliceRedactions(raw string, addPair func(string, string)) {
	cols := strings.Split(raw, ",")
	envMask := make([]bool, len(cols))
	for i := range envMask {
		envMask[i] = true
	}
	appendCSVStringToSliceRedactionsMasked(cols, envMask, addPair)
}

func appendCSVStringToSliceRedactionsMasked(cols []string, envMask []bool, addPair func(string, string)) {
	if len(cols) == 0 {
		return
	}
	hasEnv := false
	allEnv := true
	for i := range cols {
		if i < len(envMask) && envMask[i] {
			hasEnv = true
		} else {
			allEnv = false
		}
	}
	if !hasEnv {
		return
	}
	fullBracketed := "[" + strings.Join(cols, " ") + "]"
	if allEnv {
		addPair("("+fullBracketed+")", "([REDACTED])")
		addPair(strconv.Quote(fullBracketed), "[REDACTED]")
		addPair("'"+fullBracketed+"'", "'[REDACTED]'")
		addPair(fullBracketed, "[REDACTED]")
	} else {
		maskedCols := make([]string, len(cols))
		for i, col := range cols {
			if i < len(envMask) && envMask[i] {
				maskedCols[i] = "[REDACTED]"
			} else {
				maskedCols[i] = col
			}
		}
		maskedBracketed := "[" + strings.Join(maskedCols, " ") + "]"
		addPair("("+fullBracketed+")", "("+maskedBracketed+")")
		addPair(strconv.Quote(fullBracketed), strconv.Quote(maskedBracketed))
		addPair("'"+fullBracketed+"'", "'"+maskedBracketed+"'")
		addPair(fullBracketed, maskedBracketed)
	}
	for i, col := range cols {
		if i >= len(envMask) || !envMask[i] || col == "" {
			continue
		}
		appendSliceStringElemRedactions(col, addPair)
		if trimmed := strings.TrimSpace(col); trimmed != "" && trimmed != col {
			appendSliceStringElemRedactions(trimmed, addPair)
		}
	}
}

func appendInterpolatedSliceEntries(rawSlice []any, resolvedNode any, pathParts []string, entries *[]interpolatedFieldRedaction, invalidGroups *[]interpolatedInvalidKeyGroup, forceAll bool, lookupEnv func(string) (string, bool)) {
	resSlice, hasResSlice := normalizeSliceAny(resolvedNode)
	if !hasResSlice {
		return
	}
	if len(resSlice) > 0 && (forceAll || slices.ContainsFunc(rawSlice, containsInterpolation)) {
		sliceVariants := [][]any{resSlice}
		if normAny, normErr := normalizeNestedMapsToStringKeys(resSlice); normErr == nil {
			if normSlice, ok := normalizeSliceAny(normAny); ok && normSlice != nil {
				sliceVariants = append(sliceVariants, normSlice)
			}
		}
		addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
			for _, variant := range sliceVariants {
				fullParts := make([]string, len(variant))
				for i, elem := range variant {
					fullParts[i] = fmt.Sprint(elem)
				}
				fullBracketed := "[" + strings.Join(fullParts, " ") + "]"
				if forceAll || rawSlice == nil || len(rawSlice) != len(variant) {
					addPair("("+fullBracketed+")", "([REDACTED])")
					addPair(strconv.Quote(fullBracketed), "[REDACTED]")
					addPair("'"+fullBracketed+"'", "'[REDACTED]'")
					addPair(fullBracketed, "[REDACTED]")
					continue
				}
				maskedParts := make([]string, len(variant))
				changed := false
				for i := range variant {
					if containsInterpolation(rawSlice[i]) {
						maskedParts[i] = "[REDACTED]"
						changed = true
					} else {
						maskedParts[i] = fullParts[i]
					}
				}
				if !changed {
					continue
				}
				maskedBracketed := "[" + strings.Join(maskedParts, " ") + "]"
				addPair("("+fullBracketed+")", "("+maskedBracketed+")")
				addPair(strconv.Quote(fullBracketed), strconv.Quote(maskedBracketed))
				addPair("'"+fullBracketed+"'", "'"+maskedBracketed+"'")
				addPair(fullBracketed, maskedBracketed)
			}
		})
	}
	if forceAll || rawSlice == nil {
		for _, resElem := range resSlice {
			appendInterpolatedErrorEntriesWithOptions(nil, resElem, pathParts, entries, invalidGroups, true, true, lookupEnv)
		}
		return
	}
	for i, rawElem := range rawSlice {
		var resElem any
		if i < len(resSlice) {
			resElem = resSlice[i]
		}
		appendInterpolatedErrorEntriesWithOptions(rawElem, resElem, pathParts, entries, invalidGroups, false, true, lookupEnv)
	}
}

func appendInterpolatedErrorEntriesWithOptions(rawNode, resolvedNode any, pathParts []string, entries *[]interpolatedFieldRedaction, invalidGroups *[]interpolatedInvalidKeyGroup, forceAll, fromSlice bool, lookupEnv func(string) (string, bool)) {
	if rawNode == nil && !forceAll {
		return
	}
	if rawKeys, rawBuckets, ok := collectOrderedYAMLMapBuckets(rawNode); ok {
		resKeys, resBuckets, isResMap := collectOrderedYAMLMapBuckets(resolvedNode)
		if len(pathParts) > 0 && isResMap && len(resBuckets) > 0 && (forceAll || containsInterpolation(rawNode)) {
			addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
				appendFormattedContainerRedactions(resolvedNode, addPair)
			})
		}
		rawHasInterpKey := false
		for _, k := range rawKeys {
			if hasUnescapedConfmapInterpolation(k) {
				rawHasInterpKey = true
				break
			}
		}
		var groupInvalidKeys []string
		var groupBridgeKeys []string
		matchedResKeys := make(map[string]struct{}, len(rawKeys))
		for _, k := range rawKeys {
			rawVals := rawBuckets[k]
			keyIsInterp := hasUnescapedConfmapInterpolation(k)
			childForceAll := forceAll || keyIsInterp
			isCollidingBucket := len(rawVals) > 1 || len(resBuckets[k]) > 1
			bucketHasInterp := childForceAll || slices.ContainsFunc(rawVals, containsInterpolation)
			resVals, found := resBuckets[k]
			if found {
				matchedResKeys[k] = struct{}{}
				if (childForceAll || (isCollidingBucket && bucketHasInterp)) && k != "" {
					groupInvalidKeys = appendMapKeySegments(k, groupInvalidKeys)
					appendMapKeyBracketEntry(pathParts, k, entries)
				} else if strings.ContainsRune(k, '\n') {
					groupBridgeKeys = appendMapKeySegments(k, groupBridgeKeys)
				}
			}
			childParts := append(slices.Clone(pathParts), k)
			// Never silently collapse colliding non-string keys: iterate every
			// raw/resolved value in the bucket and propagate bucket-level
			// interpolation across colliding entries so literal siblings never mask
			// interpolated siblings.
			if isCollidingBucket {
				if bucketHasInterp && len(pathParts) > 0 && len(resVals) > 0 {
					addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
						for _, resChild := range resVals {
							appendResolvedScalarRedactions(resChild, addPair)
						}
					})
				}
				for _, rv := range rawVals {
					for _, resChild := range resVals {
						appendInterpolatedErrorEntriesWithOptions(rv, resChild, childParts, entries, invalidGroups, bucketHasInterp, false, lookupEnv)
					}
					if len(resVals) == 0 {
						appendInterpolatedErrorEntriesWithOptions(rv, nil, childParts, entries, invalidGroups, bucketHasInterp, false, lookupEnv)
					}
				}
				continue
			}
			var resChild any
			if len(resVals) == 1 {
				resChild = resVals[0]
			}
			appendInterpolatedErrorEntriesWithOptions(rawVals[0], resChild, childParts, entries, invalidGroups, childForceAll, false, lookupEnv)
		}
		if isResMap && (forceAll || rawHasInterpKey) {
			for _, rk := range resKeys {
				if _, seen := matchedResKeys[rk]; seen {
					continue
				}
				if rk != "" {
					groupInvalidKeys = appendMapKeySegments(rk, groupInvalidKeys)
					appendMapKeyBracketEntry(pathParts, rk, entries)
				}
				childParts := append(slices.Clone(pathParts), rk)
				for _, resChild := range resBuckets[rk] {
					appendInterpolatedErrorEntriesWithOptions(nil, resChild, childParts, entries, invalidGroups, true, false, lookupEnv)
				}
			}
		}
		appendInvalidKeyGroupWithBridgeKeys(pathParts, groupInvalidKeys, groupBridgeKeys, invalidGroups)
		return
	}
	if rawSlice, ok := normalizeSliceAny(rawNode); ok {
		appendInterpolatedSliceEntries(rawSlice, resolvedNode, pathParts, entries, invalidGroups, forceAll, lookupEnv)
		return
	}
	var rawStrVal string
	if rawVal, ok := rawNode.(string); ok {
		rawStrVal = rawVal
		if !forceAll && !hasUnescapedConfmapInterpolation(rawVal) {
			return
		}
	} else if !forceAll {
		return
	}
	if _, resBuckets, isMap := collectOrderedYAMLMapBuckets(resolvedNode); isMap {
		if len(resBuckets) > 0 {
			addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
				appendFormattedContainerRedactions(resolvedNode, addPair)
			})
		}
		appendInterpolatedErrorEntriesWithOptions(map[string]any{}, resolvedNode, pathParts, entries, invalidGroups, true, false, lookupEnv)
		return
	}
	if _, isSlice := normalizeSliceAny(resolvedNode); isSlice {
		appendInterpolatedSliceEntries(nil, resolvedNode, pathParts, entries, invalidGroups, true, lookupEnv)
		return
	}
	addInterpolatedEntry(pathParts, entries, false, func(addPair func(string, string)) {
		if isCSVStringToSlicePath(pathParts) {
			if resStr, ok := resolvedNode.(string); ok {
				if !fromSlice && resStr != "" {
					cols, envMask, envMaskedStr := splitCSVElementsWithEnvMask(rawStrVal, resStr, forceAll, lookupEnv)
					if envMaskedStr != resStr {
						addPair(strconv.Quote(resStr), strconv.Quote(envMaskedStr))
						addPair("'"+resStr+"'", "'"+envMaskedStr+"'")
					}
					appendCSVStringToSliceRedactionsMasked(cols, envMask, addPair)
				} else if fromSlice {
					appendSliceStringElemRedactions(resStr, addPair)
				}
				return
			}
			if fromSlice && resolvedNode != nil {
				appendSliceStringElemRedactions(fmt.Sprint(resolvedNode), addPair)
				return
			}
		}
		appendResolvedScalarRedactions(resolvedNode, addPair)
	})
}

func isPathIdentOrDotByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' ||
		b == '.'
}

func containsExactPathToken(line, token string) bool {
	if token == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(line[start:], token)
		if idx < 0 {
			return false
		}
		absIdx := start + idx
		endIdx := absIdx + len(token)
		leftOK := absIdx == 0 || !isPathIdentOrDotByte(line[absIdx-1])
		rightOK := endIdx == len(line) || !isPathIdentOrDotByte(line[endIdx])
		if leftOK && rightOK {
			return true
		}
		start = absIdx + 1
	}
}

func cutExporterErrorPrefix(s string) (string, bool) {
	s = strings.TrimPrefix(s, "Error: ")
	rest, ok := strings.CutPrefix(s, "exporters::")
	if !ok {
		return s, false
	}
	idxDouble := strings.Index(rest, "::")
	idxColonSpace := strings.Index(rest, ": ")
	switch {
	case idxDouble >= 0 && (idxColonSpace < 0 || idxDouble < idxColonSpace):
		return rest[idxDouble+2:], true
	case idxColonSpace >= 0:
		return rest[idxColonSpace+2:], true
	default:
		return s, false
	}
}

func extractLeadingTopLevelPath(s string) []string {
	end := 0
	for end < len(s) && isPathIdentOrDotByte(s[end]) {
		end++
	}
	if end == 0 {
		return nil
	}
	if end < len(s) {
		switch s[end] {
		case ' ', ':', '[':
		default:
			return nil
		}
	}
	pathStr := strings.TrimSuffix(s[:end], ".")
	parts := strings.Split(pathStr, ".")
	if len(parts) == 0 {
		return nil
	}
	if _, ok := bigQueryConfigTopLevelSections[parts[0]]; !ok {
		return nil
	}
	if parts[0] == "sending_queue" {
		if _, afterColon, hasColon := strings.Cut(s[end:], ":"); hasColon {
			afterColon = strings.TrimSpace(afterColon)
			if sub, _, ok := strings.Cut(afterColon, ":"); ok && isSubScopeToken(sub) {
				return []string{"sending_queue", sub}
			}
		}
	}
	return parts
}

func isSubScopeToken(tok string) bool {
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		b := tok[i]
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' {
			return false
		}
	}
	return true
}

func isKnownDirectSectionChild(tok string) bool {
	switch tok {
	case "batch", "backpressure", "keepalive", "search_index":
		return true
	default:
		return false
	}
}

func updateErrorBlockAndLineScope(line string, initialScope, blockScope []string) ([]string, []string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return blockScope, blockScope
	}
	if rest, ok := cutExporterErrorPrefix(trimmed); ok {
		trimmed = strings.TrimSpace(rest)
	} else {
		trimmed = strings.TrimPrefix(trimmed, "Error: ")
	}
	if afterBullet, ok := strings.CutPrefix(trimmed, "*"); ok && (afterBullet == "" || afterBullet[0] == ' ' || afterBullet[0] == '\t') {
		trimmed = strings.TrimSpace(afterBullet)
	}
	base := slices.Clone(initialScope)

	if len(trimmed) > 0 && trimmed[0] == '\'' {
		if endQuote := strings.IndexByte(trimmed[1:], '\''); endQuote >= 0 {
			sec := trimmed[1 : 1+endQuote]
			after := trimmed[2+endQuote:]
			if sec == "" {
				return blockScope, blockScope
			}
			if sec == "exporters" {
				return base, base
			}
			isContainer := strings.Contains(after, "decoding failed due to the following error(s):")
			secParts := strings.Split(sec, ".")
			if _, isTop := bigQueryConfigTopLevelSections[secParts[0]]; isTop {
				var next []string
				if len(base) > 0 && len(secParts) >= len(base) && slices.Equal(secParts[:len(base)], base) {
					next = slices.Clone(secParts)
				} else {
					next = append(slices.Clone(base), secParts...)
				}
				if isContainer {
					return next, next
				}
				return base, next
			}
			parentScope := blockScope
			if isContainer && isKnownDirectSectionChild(secParts[0]) && len(parentScope) > 1 {
				parentScope = parentScope[:1]
			}
			next := append(slices.Clone(parentScope), secParts...)
			if isContainer {
				return next, next
			}
			return blockScope, next
		}
	}

	if topParts := extractLeadingTopLevelPath(trimmed); len(topParts) > 0 {
		afterTop := strings.TrimPrefix(trimmed, strings.Join(topParts, "."))
		if !strings.HasPrefix(afterTop, ":") || !strings.Contains(trimmed, "' value expected ") {
			// Keep section block scope for top-level Validate() lines so indented/following
			// sub-section lines (e.g. "batch: ..." after "sending_queue: ...") stay scoped.
			sectionDepth := 1
			if topParts[0] == "sending_queue" && len(topParts) >= 2 && topParts[1] == "batch" {
				sectionDepth = 2
			}
			var nextBlock, nextLine []string
			if len(base) > 0 && slices.Equal(topParts[:1], base[:1]) {
				nextBlock = slices.Clone(topParts[:sectionDepth])
				nextLine = slices.Clone(topParts)
			} else {
				nextBlock = append(slices.Clone(base), topParts[:sectionDepth]...)
				nextLine = append(slices.Clone(base), topParts...)
			}
			return nextBlock, nextLine
		}
	}

	if !strings.Contains(trimmed, "' value expected ") {
		if subKey, _, ok := strings.Cut(trimmed, ":"); ok && isSubScopeToken(subKey) {
			if len(blockScope) > 0 {
				next := append(slices.Clone(blockScope[:1]), subKey)
				return next, next
			}
		}
	}

	return blockScope, blockScope
}

func ancestorsMatchScope(ancestors []string, line string, lineScope []string) bool {
	if len(ancestors) >= 2 && containsExactPathToken(line, strings.Join(ancestors, ".")) {
		return true
	}
	for _, anc := range ancestors {
		if slices.Contains(lineScope, anc) || containsExactPathToken(line, anc) {
			continue
		}
		return false
	}
	return true
}

type lineTokenMatchSets struct {
	quotedUnq    map[string]struct{}
	brackets     map[string]struct{}
	singleQuotes map[string]struct{}
	exactRuns    map[string]struct{}
	ancestorsOK  map[string]bool
}

func ancestorsMatchScopeCached(ancestors []string, line string, lineScope []string, cache map[string]bool) bool {
	if len(ancestors) == 0 {
		return true
	}
	if cache != nil {
		key := strings.Join(ancestors, "\x00")
		if ok, hit := cache[key]; hit {
			return ok
		}
		ok := ancestorsMatchScope(ancestors, line, lineScope)
		cache[key] = ok
		return ok
	}
	return ancestorsMatchScope(ancestors, line, lineScope)
}

func entryMatchesLineWithSets(entry interpolatedFieldRedaction, line string, lineScope []string, sets *lineTokenMatchSets) bool {
	if len(entry.parts) == 0 {
		return true
	}
	var ancCache map[string]bool
	if sets != nil {
		ancCache = sets.ancestorsOK
		if _, ok := sets.exactRuns[entry.fieldPath]; ok {
			return true
		}
		if len(entry.parts) >= 2 && ancestorsMatchScopeCached(entry.parts[:len(entry.parts)-1], line, lineScope, ancCache) {
			if _, ok := sets.exactRuns[entry.leafKey]; ok {
				ancestors := entry.parts[:len(entry.parts)-1]
				if len(lineScope) > len(ancestors) &&
					slices.Equal(lineScope[:len(ancestors)], ancestors) &&
					isKnownDirectSectionChild(lineScope[len(ancestors)]) {
					return false
				}
				return true
			}
			if _, ok := sets.quotedUnq[entry.leafKey]; ok {
				return true
			}
			if _, ok := sets.brackets[entry.leafKey]; ok {
				return true
			}
			if entry.isMapKey {
				if _, ok := sets.singleQuotes[entry.leafKey]; ok {
					return true
				}
			}
		}
	}
	if containsExactPathToken(line, entry.fieldPath) {
		return true
	}
	if len(entry.parts) >= 2 && entry.leafKey == "columns" {
		parentPath := strings.Join(entry.parts[:len(entry.parts)-1], ".")
		if containsExactPathToken(line, parentPath) {
			return true
		}
		if containsExactPathToken(line, "search_index") && ancestorsMatchScopeCached(entry.parts[:len(entry.parts)-2], line, lineScope, ancCache) {
			return true
		}
	}
	if containsExactPathToken(line, entry.leafKey) && ancestorsMatchScopeCached(entry.parts[:len(entry.parts)-1], line, lineScope, ancCache) {
		ancestors := entry.parts[:len(entry.parts)-1]
		if len(lineScope) > len(ancestors) &&
			slices.Equal(lineScope[:len(ancestors)], ancestors) &&
			isKnownDirectSectionChild(lineScope[len(ancestors)]) {
			return false
		}
		return true
	}
	if len(entry.parts) >= 2 {
		parentAncestors := entry.parts[:len(entry.parts)-1]
		if ancestorsMatchScopeCached(parentAncestors, line, lineScope, ancCache) {
			keyFirstLine, _, _ := strings.Cut(entry.leafKey, "\n")
			if strings.Contains(line, strconv.Quote(entry.leafKey)) ||
				(keyFirstLine != "" && strings.Contains(line, "["+keyFirstLine)) ||
				(entry.isMapKey && keyFirstLine != "" && strings.Contains(line, "'"+keyFirstLine+"'")) {
				return true
			}
		}
	}
	return false
}

func isInvalidKeyLastLineBoundary(rest string) bool {
	return rest == "" || strings.HasPrefix(rest, ", ")
}

func invalidKeyLastLineMatches(line, lastPattern string) bool {
	return strings.HasPrefix(line, lastPattern) && isInvalidKeyLastLineBoundary(line[len(lastPattern):])
}

func isNewlineInvalidKeyBridging(lines []string, li, end int, groups []interpolatedInvalidKeyGroup) bool {
	if end+1 >= len(lines) {
		return false
	}
	nextLine := lines[end+1]
	matchesEntry := func(entry newlineInvalidKeyEntry) bool {
		nkLines := entry.lines
		L := len(nkLines)
		if L < 2 {
			return false
		}
		lastIdx := L - 1
		for m := range lastIdx {
			if m+1 == lastIdx {
				if !invalidKeyLastLineMatches(nextLine, nkLines[lastIdx]) {
					continue
				}
			} else if nextLine != nkLines[m+1] {
				continue
			}
			startIdx := end - m
			endIdx := startIdx + lastIdx
			if startIdx < li || endIdx >= len(lines) {
				continue
			}
			if !strings.HasSuffix(lines[startIdx], nkLines[0]) {
				continue
			}
			allInteriorMatch := true
			for k := 1; k < lastIdx; k++ {
				if lines[startIdx+k] != nkLines[k] {
					allInteriorMatch = false
					break
				}
			}
			if allInteriorMatch && (m+1 == lastIdx || invalidKeyLastLineMatches(lines[endIdx], nkLines[lastIdx])) {
				return true
			}
		}
		return false
	}
	for _, grp := range groups {
		for _, entry := range grp.newlineEntries {
			if matchesEntry(entry) {
				return true
			}
		}
		for _, entry := range grp.bridgeNewlineEntries {
			if matchesEntry(entry) {
				return true
			}
		}
	}
	return false
}

type invalidKeyBridgeMatch struct {
	groupIdx int
	endIdx   int
}

type invalidKeyLineIndex struct {
	baseOffset     int
	isBoundary     []bool
	singleStart    int
	singleMatches  []invalidKeyBridgeMatch
	matchesByStart [][]invalidKeyBridgeMatch
}

// buildInvalidKeyLineIndex precomputes confmap boundary flags and multiline
// invalid-key bridge spans across lines[baseOffset:] in a single O(N) pass so
// callers processing many headers avoid repeated full-tail scans. Groups with
// maxKeyNewlines <= 0 contribute no bridge spans; non-boundary continuations
// are still tracked via isBoundary.
func buildInvalidKeyLineIndex(lines []string, baseOffset int, groups []interpolatedInvalidKeyGroup) *invalidKeyLineIndex {
	if baseOffset < 0 || baseOffset+1 >= len(lines) {
		return nil
	}
	nLines := len(lines) - baseOffset
	isBoundary := make([]bool, nLines)
	nextNonBlankHeader := true
	for p := len(lines) - 1; p > baseOffset; p-- {
		if strings.TrimSpace(lines[p]) != "" {
			nextNonBlankHeader = isStrictConfmapErrorHeaderLine(lines[p])
		}
		isBoundary[p-baseOffset] = nextNonBlankHeader
	}

	hasNewlineGroup := false
	for _, grp := range groups {
		if grp.maxKeyNewlines > 0 {
			hasNewlineGroup = true
			break
		}
	}
	if !hasNewlineGroup {
		return &invalidKeyLineIndex{
			baseOffset: baseOffset,
			isBoundary: isBoundary,
		}
	}

	singleStart := -1
	var singleMatches []invalidKeyBridgeMatch
	var matchesByStart [][]invalidKeyBridgeMatch
	recordMatch := func(startIdx, groupIdx, endIdx int) {
		if matchesByStart == nil {
			if singleStart < 0 {
				singleStart = startIdx
			}
			if startIdx == singleStart {
				for i := range singleMatches {
					if singleMatches[i].groupIdx == groupIdx {
						if endIdx > singleMatches[i].endIdx {
							singleMatches[i].endIdx = endIdx
						}
						return
					}
				}
				singleMatches = append(singleMatches, invalidKeyBridgeMatch{
					groupIdx: groupIdx,
					endIdx:   endIdx,
				})
				return
			}
			matchesByStart = make([][]invalidKeyBridgeMatch, nLines)
			matchesByStart[singleStart-baseOffset] = singleMatches
			singleMatches = nil
		}
		rel := startIdx - baseOffset
		existing := matchesByStart[rel]
		for i := range existing {
			if existing[i].groupIdx == groupIdx {
				if endIdx > existing[i].endIdx {
					existing[i].endIdx = endIdx
				}
				return
			}
		}
		matchesByStart[rel] = append(existing, invalidKeyBridgeMatch{
			groupIdx: groupIdx,
			endIdx:   endIdx,
		})
	}

	type twoLineKeyItem struct {
		groupIdx int
		nk0      string
		nk1      string
	}
	var twoLineItems []twoLineKeyItem
	for gIdx, grp := range groups {
		if grp.maxKeyNewlines <= 0 {
			continue
		}
		for _, entry := range grp.newlineEntries {
			if len(entry.lines) == 2 {
				twoLineItems = append(twoLineItems, twoLineKeyItem{
					groupIdx: gIdx,
					nk0:      entry.lines[0],
					nk1:      entry.lines[1],
				})
			}
		}
		for _, entry := range grp.bridgeNewlineEntries {
			if len(entry.lines) == 2 {
				twoLineItems = append(twoLineItems, twoLineKeyItem{
					groupIdx: gIdx,
					nk0:      entry.lines[0],
					nk1:      entry.lines[1],
				})
			}
		}
	}

	if len(twoLineItems) <= 4 {
		for _, item := range twoLineItems {
			for s := baseOffset; s < len(lines)-1; s++ {
				if strings.HasSuffix(lines[s], item.nk0) && invalidKeyLastLineMatches(lines[s+1], item.nk1) {
					recordMatch(s, item.groupIdx, s+1)
				}
			}
		}
	} else {
		type keyByteTrieNode struct {
			ch          byte
			matchID     int32
			firstChild  int32
			nextSibling int32
		}
		type keyByteTrie struct {
			root    [256]int32
			nodes   []keyByteTrieNode
			nextID  int32
			idsByS  map[string]int32
			emptyID int32
		}
		newTrie := func(capHint int) keyByteTrie {
			t := keyByteTrie{
				nodes:   make([]keyByteTrieNode, 0, capHint),
				idsByS:  make(map[string]int32, capHint),
				emptyID: -1,
			}
			for i := range t.root {
				t.root[i] = -1
			}
			return t
		}
		insertTrie := func(t *keyByteTrie, s string, reverse bool) int32 {
			if id, ok := t.idsByS[s]; ok {
				return id
			}
			if s == "" {
				id := t.nextID
				t.nextID++
				t.emptyID = id
				t.idsByS[s] = id
				return id
			}
			var firstByte byte
			if reverse {
				firstByte = s[len(s)-1]
			} else {
				firstByte = s[0]
			}
			cur := t.root[firstByte]
			if cur < 0 {
				cur = int32(len(t.nodes))
				t.nodes = append(t.nodes, keyByteTrieNode{
					ch:          firstByte,
					matchID:     -1,
					firstChild:  -1,
					nextSibling: -1,
				})
				t.root[firstByte] = cur
			}
			for step := 1; step < len(s); step++ {
				var b byte
				if reverse {
					b = s[len(s)-1-step]
				} else {
					b = s[step]
				}
				child := t.nodes[cur].firstChild
				for child >= 0 && t.nodes[child].ch != b {
					child = t.nodes[child].nextSibling
				}
				if child < 0 {
					child = int32(len(t.nodes))
					t.nodes = append(t.nodes, keyByteTrieNode{
						ch:          b,
						matchID:     -1,
						firstChild:  -1,
						nextSibling: t.nodes[cur].firstChild,
					})
					t.nodes[cur].firstChild = child
				}
				cur = child
			}
			if t.nodes[cur].matchID < 0 {
				t.nodes[cur].matchID = t.nextID
				t.nextID++
			}
			id := t.nodes[cur].matchID
			t.idsByS[s] = id
			return id
		}

		revTrie := newTrie(len(twoLineItems))
		fwdTrie := newTrie(len(twoLineItems))
		pairGroups := make(map[uint64][]int, len(twoLineItems))
		for _, item := range twoLineItems {
			id0 := insertTrie(&revTrie, item.nk0, true)
			id1 := insertTrie(&fwdTrie, item.nk1, false)
			pk := (uint64(uint32(id0)) << 32) | uint64(uint32(id1))
			gs := pairGroups[pk]
			if !slices.Contains(gs, item.groupIdx) {
				pairGroups[pk] = append(gs, item.groupIdx)
			}
		}

		var matched0, matched1 []int32
		for s := baseOffset; s < len(lines)-1; s++ {
			line0 := lines[s]
			matched0 = matched0[:0]
			if revTrie.emptyID >= 0 {
				matched0 = append(matched0, revTrie.emptyID)
			}
			if len(line0) > 0 {
				if idx := revTrie.root[line0[len(line0)-1]]; idx >= 0 {
					pos := len(line0) - 1
					for idx >= 0 {
						if revTrie.nodes[idx].matchID >= 0 {
							matched0 = append(matched0, revTrie.nodes[idx].matchID)
						}
						if pos == 0 {
							break
						}
						pos--
						b := line0[pos]
						child := revTrie.nodes[idx].firstChild
						for child >= 0 && revTrie.nodes[child].ch != b {
							child = revTrie.nodes[child].nextSibling
						}
						idx = child
					}
				}
			}
			if len(matched0) == 0 {
				continue
			}

			line1 := lines[s+1]
			matched1 = matched1[:0]
			if fwdTrie.emptyID >= 0 && isInvalidKeyLastLineBoundary(line1) {
				matched1 = append(matched1, fwdTrie.emptyID)
			}
			if len(line1) > 0 {
				if idx := fwdTrie.root[line1[0]]; idx >= 0 {
					pos := 0
					for idx >= 0 {
						if fwdTrie.nodes[idx].matchID >= 0 && isInvalidKeyLastLineBoundary(line1[pos+1:]) {
							matched1 = append(matched1, fwdTrie.nodes[idx].matchID)
						}
						pos++
						if pos >= len(line1) {
							break
						}
						b := line1[pos]
						child := fwdTrie.nodes[idx].firstChild
						for child >= 0 && fwdTrie.nodes[child].ch != b {
							child = fwdTrie.nodes[child].nextSibling
						}
						idx = child
					}
				}
			}
			if len(matched1) == 0 {
				continue
			}
			for _, id0 := range matched0 {
				for _, id1 := range matched1 {
					pk := (uint64(uint32(id0)) << 32) | uint64(uint32(id1))
					for _, gIdx := range pairGroups[pk] {
						recordMatch(s, gIdx, s+1)
					}
				}
			}
		}
	}

	markEntry := func(groupIdx int, entry newlineInvalidKeyEntry) {
		nkLines := entry.lines
		L := len(nkLines)
		if L < 3 || L > nLines {
			return
		}
		lastIdx := L - 1
		interior := nkLines[1:lastIdx]
		M := len(interior)
		lps := make([]int, M)
		j := 0
		for i := 1; i < M; i++ {
			for j > 0 && interior[i] != interior[j] {
				j = lps[j-1]
			}
			if interior[i] == interior[j] {
				j++
			}
			lps[i] = j
		}
		j = 0
		for p := baseOffset + 1; p < len(lines)-1; p++ {
			line := lines[p]
			for j > 0 && line != interior[j] {
				j = lps[j-1]
			}
			if line == interior[j] {
				j++
			}
			if j == M {
				startIdx := p - M
				endIdx := p + 1
				if strings.HasSuffix(lines[startIdx], nkLines[0]) && invalidKeyLastLineMatches(lines[endIdx], nkLines[lastIdx]) {
					recordMatch(startIdx, groupIdx, endIdx)
				}
				j = lps[j-1]
			}
		}
	}

	for gIdx, grp := range groups {
		if grp.maxKeyNewlines <= 1 {
			continue
		}
		for _, entry := range grp.newlineEntries {
			markEntry(gIdx, entry)
		}
		for _, entry := range grp.bridgeNewlineEntries {
			markEntry(gIdx, entry)
		}
	}

	return &invalidKeyLineIndex{
		baseOffset:     baseOffset,
		isBoundary:     isBoundary,
		singleStart:    singleStart,
		singleMatches:  singleMatches,
		matchesByStart: matchesByStart,
	}
}

func (idx *invalidKeyLineIndex) matchesAt(pos int) []invalidKeyBridgeMatch {
	if idx == nil || pos < idx.baseOffset {
		return nil
	}
	if len(idx.matchesByStart) > 0 {
		rel := pos - idx.baseOffset
		if rel < len(idx.matchesByStart) {
			return idx.matchesByStart[rel]
		}
		return nil
	}
	if len(idx.singleMatches) > 0 && pos == idx.singleStart {
		return idx.singleMatches
	}
	return nil
}

func findInvalidKeySpanEndWithIndex(lines []string, li int, idx *invalidKeyLineIndex, allowedMask []uint64, allowedGen uint64) int {
	if idx == nil || li < idx.baseOffset || li+1 >= len(lines) {
		return li
	}
	bridgedUntil := li
	advanceBridges := func(pos int) {
		for _, m := range idx.matchesAt(pos) {
			if allowedMask == nil || allowedMask[m.groupIdx] == allowedGen {
				if m.endIdx > bridgedUntil {
					bridgedUntil = m.endIdx
				}
			}
		}
	}
	advanceBridges(li)
	end := li
	for end+1 < len(lines) {
		if idx.isBoundary[end+1-idx.baseOffset] && end >= bridgedUntil {
			break
		}
		end++
		advanceBridges(end)
	}
	return end
}

// findInvalidKeySpanEnd extends li across non-boundary continuation lines and
// newline-containing invalid keys in amortized O(N) time across lines[li:] via
// a backward non-blank boundary pass and KMP interior line matching.
func findInvalidKeySpanEnd(lines []string, li int, groups []interpolatedInvalidKeyGroup) int {
	idx := buildInvalidKeyLineIndex(lines, li, groups)
	return findInvalidKeySpanEndWithIndex(lines, li, idx, nil, 0)
}

type invalidKeySegOffset struct {
	start int
	end   int
}

// collectMultiCommaKeyMatchStarts records, for each segment index r, the earliest
// starting segment (1-indexed as startSeg+1, or 0 for none) of any registered
// multi-comma invalid key ending at r. Because every shorter suffix ending at r
// lies strictly inside that longest match, interval union avoids walking dictFail.
func collectMultiCommaKeyMatchStarts(listStr string, segOffsets []invalidKeySegOffset, groups []interpolatedInvalidKeyGroup) []int {
	var bestStartPlus1ByEnd []int
	for _, grp := range groups {
		root := grp.multiAC
		if root == nil {
			continue
		}
		node := root
		for segIdx, off := range segOffsets {
			seg := listStr[off.start:off.end]
			for node != root && node.children[seg] == nil {
				node = node.fail
			}
			if next := node.children[seg]; next != nil {
				node = next
			}
			best := node
			if best.termSegs == 0 {
				best = best.dictFail
			}
			if best != nil && best.termSegs > 0 {
				startPlus1 := (segIdx + 1 - best.termSegs) + 1
				if bestStartPlus1ByEnd == nil {
					bestStartPlus1ByEnd = make([]int, len(segOffsets))
				}
				if bestStartPlus1ByEnd[segIdx] == 0 || startPlus1 < bestStartPlus1ByEnd[segIdx] {
					bestStartPlus1ByEnd[segIdx] = startPlus1
				}
			}
		}
	}
	return bestStartPlus1ByEnd
}

func redactInvalidKeyListSpan(lines []string, li int, groups []interpolatedInvalidKeyGroup) (newLine string, consumedExtra int, matched bool) {
	return redactInvalidKeyListSpanWithIndex(lines, li, groups, nil, nil, 0)
}

func findInvalidKeySpanEndWithTail(
	firstLine string,
	prefixLines, lines []string,
	contStartIdx int,
	groups []interpolatedInvalidKeyGroup,
	idx *invalidKeyLineIndex,
	allowedMask []uint64,
	allowedGen uint64,
) int {
	linesOffset := 1 + len(prefixLines)
	totalLen := linesOffset + max(0, len(lines)-contStartIdx)
	if totalLen <= 1 {
		return 0
	}
	logicalLine := func(p int) string {
		if p == 0 {
			return firstLine
		}
		if p <= len(prefixLines) {
			return prefixLines[p-1]
		}
		return lines[contStartIdx+p-linesOffset]
	}
	isBoundaryAt := func(p int) bool {
		if p >= linesOffset {
			linePos := contStartIdx + (p - linesOffset)
			if idx != nil && linePos > idx.baseOffset {
				return idx.isBoundary[linePos-idx.baseOffset]
			}
			for m := linePos; m < len(lines); m++ {
				if strings.TrimSpace(lines[m]) != "" {
					return isStrictConfmapErrorHeaderLine(lines[m])
				}
			}
			return true
		}
		for m := p; m < linesOffset; m++ {
			if strings.TrimSpace(logicalLine(m)) != "" {
				return isStrictConfmapErrorHeaderLine(logicalLine(m))
			}
		}
		if contStartIdx < len(lines) {
			if idx != nil && contStartIdx > idx.baseOffset {
				return idx.isBoundary[contStartIdx-idx.baseOffset]
			}
			for m := contStartIdx; m < len(lines); m++ {
				if strings.TrimSpace(lines[m]) != "" {
					return isStrictConfmapErrorHeaderLine(lines[m])
				}
			}
		}
		return true
	}

	prefixMaxEnd := make([]int, linesOffset)
	checkEntry := func(entry newlineInvalidKeyEntry) {
		nkLines := entry.lines
		L := len(nkLines)
		if L < 2 {
			return
		}
		lastIdx := L - 1
		for startRel := 0; startRel < linesOffset && startRel+lastIdx < totalLen; startRel++ {
			if !strings.HasSuffix(logicalLine(startRel), nkLines[0]) {
				continue
			}
			allInterior := true
			for k := 1; k < lastIdx; k++ {
				if logicalLine(startRel+k) != nkLines[k] {
					allInterior = false
					break
				}
			}
			if allInterior && invalidKeyLastLineMatches(logicalLine(startRel+lastIdx), nkLines[lastIdx]) {
				if startRel+lastIdx > prefixMaxEnd[startRel] {
					prefixMaxEnd[startRel] = startRel + lastIdx
				}
			}
		}
	}
	for _, grp := range groups {
		if grp.maxKeyNewlines <= 0 {
			continue
		}
		for _, entry := range grp.newlineEntries {
			checkEntry(entry)
		}
		for _, entry := range grp.bridgeNewlineEntries {
			checkEntry(entry)
		}
	}

	bridgedUntil := 0
	advanceBridges := func(p int) {
		if p < linesOffset {
			if prefixMaxEnd[p] > bridgedUntil {
				bridgedUntil = prefixMaxEnd[p]
			}
			return
		}
		linePos := contStartIdx + (p - linesOffset)
		for _, m := range idx.matchesAt(linePos) {
			if allowedMask == nil || allowedMask[m.groupIdx] == allowedGen {
				tailEnd := linesOffset + (m.endIdx - contStartIdx)
				if tailEnd > bridgedUntil {
					bridgedUntil = tailEnd
				}
			}
		}
	}
	advanceBridges(0)
	endRel := 0
	for endRel+1 < totalLen {
		if isBoundaryAt(endRel+1) && endRel >= bridgedUntil {
			break
		}
		endRel++
		advanceBridges(endRel)
	}
	return endRel
}

func redactInvalidKeyListSpanWithIndex(
	lines []string,
	li int,
	groups []interpolatedInvalidKeyGroup,
	idx *invalidKeyLineIndex,
	allowedMask []uint64,
	allowedGen uint64,
) (newLine string, consumedExtra int, matched bool) {
	if li < 0 || li >= len(lines) || len(groups) == 0 {
		return "", 0, false
	}
	maxCommaSpan := 1
	maxNL := 0
	for _, grp := range groups {
		maxCommaSpan = max(maxCommaSpan, grp.maxCommaSpan)
		maxNL = max(maxNL, grp.maxKeyNewlines)
	}
	end := li
	if maxNL > 0 {
		if idx != nil {
			end = findInvalidKeySpanEndWithIndex(lines, li, idx, allowedMask, allowedGen)
		} else {
			end = findInvalidKeySpanEnd(lines, li, groups)
		}
	}
	spanLine := lines[li]
	if end > li {
		spanLine = strings.Join(lines[li:end+1], "\n")
	}
	return redactInvalidKeyListSpanFromSpan(spanLine, end-li, maxCommaSpan, groups)
}

func redactInvalidKeyListSpanWithTail(
	firstLine string,
	prefixLines, lines []string,
	contStartIdx int,
	groups []interpolatedInvalidKeyGroup,
	idx *invalidKeyLineIndex,
	allowedMask []uint64,
	allowedGen uint64,
) (newLine string, consumedExtra int, matched bool) {
	if len(groups) == 0 {
		return "", 0, false
	}
	maxCommaSpan := 1
	maxNL := 0
	for _, grp := range groups {
		maxCommaSpan = max(maxCommaSpan, grp.maxCommaSpan)
		maxNL = max(maxNL, grp.maxKeyNewlines)
	}
	endRel := 0
	if maxNL > 0 {
		endRel = findInvalidKeySpanEndWithTail(firstLine, prefixLines, lines, contStartIdx, groups, idx, allowedMask, allowedGen)
	}
	spanLine := firstLine
	if endRel > 0 {
		parts := make([]string, 0, endRel+1)
		parts = append(parts, firstLine)
		pConsumed := min(endRel, len(prefixLines))
		parts = append(parts, prefixLines[:pConsumed]...)
		if rem := endRel - pConsumed; rem > 0 {
			parts = append(parts, lines[contStartIdx:contStartIdx+rem]...)
		}
		spanLine = strings.Join(parts, "\n")
	}
	return redactInvalidKeyListSpanFromSpan(spanLine, endRel, maxCommaSpan, groups)
}

func redactInvalidKeyListSpanFromSpan(
	spanLine string,
	consumedExtra int,
	maxCommaSpan int,
	groups []interpolatedInvalidKeyGroup,
) (newLine string, extra int, matched bool) {
	invalidIdx := findUnquotedInvalidKeysMarker(spanLine)
	if invalidIdx < 0 {
		return "", 0, false
	}
	head := spanLine[:invalidIdx]
	tail := spanLine[invalidIdx+len(invalidKeysMarker):]
	lead := ""
	listStr := tail
	if afterSp, hasSp := strings.CutPrefix(tail, " "); hasSp {
		lead = " "
		listStr = afterSp
	}
	keyExists := func(cand string) bool {
		for _, grp := range groups {
			if _, hit := grp.keySet[cand]; hit {
				return true
			}
		}
		return false
	}

	var out strings.Builder
	changed := false
	lastCopied := 0
	if maxCommaSpan <= 1 {
		for pos, hasSeg := 0, true; hasSeg; {
			var segEnd, nextPos int
			var nextHasSeg bool
			if rel := strings.Index(listStr[pos:], ", "); rel < 0 {
				segEnd = len(listStr)
				nextHasSeg = false
			} else {
				segEnd = pos + rel
				nextPos = segEnd + 2
				nextHasSeg = true
			}
			if keyExists(listStr[pos:segEnd]) {
				if !changed {
					out.Grow(len(listStr))
					changed = true
				}
				out.WriteString(listStr[lastCopied:pos])
				out.WriteString("[REDACTED]")
				if nextHasSeg {
					out.WriteString(", ")
					lastCopied = nextPos
				} else {
					lastCopied = len(listStr)
				}
			}
			pos = nextPos
			hasSeg = nextHasSeg
		}
	} else {
		var segOffsets []invalidKeySegOffset
		for pos, hasSeg := 0, true; hasSeg; {
			if rel := strings.Index(listStr[pos:], ", "); rel < 0 {
				segOffsets = append(segOffsets, invalidKeySegOffset{start: pos, end: len(listStr)})
				hasSeg = false
			} else {
				segOffsets = append(segOffsets, invalidKeySegOffset{start: pos, end: pos + rel})
				pos = pos + rel + 2
			}
		}
		bestStartPlus1ByEnd := collectMultiCommaKeyMatchStarts(listStr, segOffsets, groups)
		type invalidKeySegInterval struct {
			start int
			end   int
		}
		var merged []invalidKeySegInterval
		for segIdx, off := range segOffsets {
			var startSeg int
			switch {
			case bestStartPlus1ByEnd != nil && bestStartPlus1ByEnd[segIdx] > 0:
				startSeg = bestStartPlus1ByEnd[segIdx] - 1
			case keyExists(listStr[off.start:off.end]):
				startSeg = segIdx
			default:
				continue
			}
			for len(merged) > 0 && startSeg <= merged[len(merged)-1].end {
				if merged[len(merged)-1].start < startSeg {
					startSeg = merged[len(merged)-1].start
				}
				merged = merged[:len(merged)-1]
			}
			merged = append(merged, invalidKeySegInterval{start: startSeg, end: segIdx})
		}
		if len(merged) > 0 {
			out.Grow(len(listStr))
			changed = true
			for _, iv := range merged {
				segStartByte := segOffsets[iv.start].start
				if segStartByte > lastCopied {
					out.WriteString(listStr[lastCopied:segStartByte])
				}
				out.WriteString("[REDACTED]")
				if iv.end+1 < len(segOffsets) {
					out.WriteString(", ")
					lastCopied = segOffsets[iv.end+1].start
				} else {
					lastCopied = len(listStr)
				}
			}
		}
	}
	if !changed {
		return "", 0, false
	}
	if lastCopied < len(listStr) {
		out.WriteString(listStr[lastCopied:])
	}
	return head + invalidKeysMarker + lead + out.String(), consumedExtra, true
}

func isStrictConfmapErrorHeaderLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	if rest, ok := cutExporterErrorPrefix(trimmed); ok {
		trimmed = strings.TrimSpace(rest)
	} else {
		trimmed = strings.TrimPrefix(trimmed, "Error: ")
	}
	if strings.HasPrefix(trimmed, "* ") ||
		strings.HasPrefix(trimmed, "error decoding '") ||
		strings.HasPrefix(trimmed, "error unmarshaling ") {
		return true
	}
	if len(trimmed) > 0 && trimmed[0] == '\'' {
		if endQuote := strings.IndexByte(trimmed[1:], '\''); endQuote >= 0 {
			sec := trimmed[1 : 1+endQuote]
			after := trimmed[2+endQuote:]
			if strings.HasPrefix(after, " ") || strings.HasPrefix(after, ": ") {
				return true
			}
			secParts := strings.Split(sec, ".")
			if sec == "" || sec == "exporters" || isKnownDirectSectionChild(secParts[0]) {
				if strings.Contains(after, "': got '") || strings.Contains(after, "decoding failed") || strings.Contains(after, "unexpected ") || strings.Contains(after, "has invalid keys:") {
					return true
				}
			}
			if _, isTop := bigQueryConfigTopLevelSections[secParts[0]]; isTop {
				if strings.Contains(after, "': got '") || strings.Contains(after, "decoding failed") || strings.Contains(after, "unexpected ") || strings.Contains(after, "has invalid keys:") {
					return true
				}
			}
		}
	}
	return false
}

func isConfmapSpanBoundaryAtTail(prefixLines, lines []string, contStartIdx, tailPos int) bool {
	tailLen := len(prefixLines) + max(0, len(lines)-contStartIdx)
	if tailPos < 0 || tailPos >= tailLen {
		return true
	}
	tailAt := func(p int) string {
		if p < len(prefixLines) {
			return prefixLines[p]
		}
		return lines[contStartIdx+p-len(prefixLines)]
	}
	if strings.TrimSpace(tailAt(tailPos)) == "" {
		for m := tailPos + 1; m < tailLen; m++ {
			cand := tailAt(m)
			if strings.TrimSpace(cand) == "" {
				continue
			}
			return isStrictConfmapErrorHeaderLine(cand)
		}
		return true
	}
	return isStrictConfmapErrorHeaderLine(tailAt(tailPos))
}

func redactConfmapGotExpectedLinesFrom(
	firstLine string,
	prefixLines, lines []string,
	contStartIdx int,
	leafKeys []string,
) (collapsed string, tailConsumed int, matched bool, ambiguous bool) {
	line := firstLine
	tailLen := len(prefixLines) + max(0, len(lines)-contStartIdx)
	tailAt := func(p int) string {
		if p < len(prefixLines) {
			return prefixLines[p]
		}
		return lines[contStartIdx+p-len(prefixLines)]
	}
	for _, leaf := range leafKeys {
		if leaf == "" {
			continue
		}
		needle := "for '" + leaf + "': got '"
		idx := strings.Index(line, needle)
		if idx < 0 {
			continue
		}
		valStart := idx + len(needle)
		hasBest := false
		bestEndTail := -1
		bestEndOffset := -1
		if endRel := strings.LastIndex(line[valStart:], "' value expected "); endRel >= 0 {
			hasBest = true
			bestEndOffset = valStart + endRel
		}
		for k := 0; k < tailLen; k++ {
			if hasBest && isConfmapSpanBoundaryAtTail(prefixLines, lines, contStartIdx, k) {
				break
			}
			if endRel := strings.LastIndex(tailAt(k), "' value expected "); endRel >= 0 {
				hasBest = true
				bestEndTail = k
				bestEndOffset = endRel
			}
		}
		if !hasBest {
			// Ambiguous or unclosed multiline "got '" boundary: fail closed rather
			// than leaving trailing lines unredacted.
			return line[:valStart] + "[REDACTED]'", tailLen, true, true
		}
		var suffix string
		if bestEndTail < 0 {
			suffix = line[bestEndOffset:]
		} else {
			suffix = tailAt(bestEndTail)[bestEndOffset:]
		}
		return line[:valStart] + "[REDACTED]" + suffix, bestEndTail + 1, true, false
	}
	return line, 0, false, false
}

// findClosingDoubleQuote returns the index in s of the first unescaped '"',
// tracking backslash escapes ('\\' and '\"') so escaped quotes inside Go-quoted
// errors (such as time.ParseDuration) are not mistaken for closing delimiters.
func findClosingDoubleQuote(s string) int {
	return findClosingDoubleQuoteWithLineLimit(s, false)
}

func findClosingDoubleQuoteOnLine(s string) int {
	return findClosingDoubleQuoteWithLineLimit(s, true)
}

func findClosingDoubleQuoteWithLineLimit(s string, stopOnNewline bool) int {
	escaped := false
	for i := 0; i < len(s); {
		if stopOnNewline && s[i] == '\n' {
			return -1
		}
		if escaped {
			escaped = false
			i++
			continue
		}
		if len(s)-i >= 16 && s[i] != '\\' && s[i] != '"' {
			step := nextQuoteEscapeOrNewline(s[i:], stopOnNewline)
			if step < 0 {
				return -1
			}
			i += step
			continue
		}
		switch s[i] {
		case '\\':
			escaped = true
		case '"':
			return i
		}
		i++
	}
	return -1
}

func redactEarliestDurationClause(line string, searchFrom int) (out string, nextSearch int, matched bool, ambiguous bool) {
	const (
		unknownUnitPrefix         = `time: unknown unit "`
		unknownUnitRedactedPrefix = `time: unknown unit [REDACTED] in duration "`
		inDurationPrefix          = ` in duration "`
		inDurationRedactedPrefix  = ` in duration [REDACTED]`
		redactedUnknownClause     = `[REDACTED] in duration [REDACTED]`
	)
	bestIdx := -1
	bestKind := ""
	for _, cand := range []string{
		unknownUnitPrefix,
		unknownUnitRedactedPrefix,
		`time: invalid duration "`,
		`time: missing unit in duration "`,
	} {
		if rel := strings.Index(line[searchFrom:], cand); rel >= 0 {
			pos := searchFrom + rel
			if bestIdx < 0 || pos < bestIdx {
				bestIdx = pos
				bestKind = cand
			}
		}
	}
	if bestIdx < 0 {
		return line, len(line), false, false
	}
	valStart := bestIdx + len(bestKind)
	switch bestKind {
	case unknownUnitPrefix:
		unitEndRel := findClosingDoubleQuote(line[valStart:])
		if unitEndRel < 0 {
			return line[:valStart-1] + "[REDACTED]", len(line), true, true
		}
		afterUnit := line[valStart+unitEndRel+1:]
		if strings.HasPrefix(afterUnit, inDurationRedactedPrefix) {
			out = line[:valStart-1] + redactedUnknownClause + afterUnit[len(inDurationRedactedPrefix):]
			return out, valStart - 1 + len(redactedUnknownClause), true, false
		}
		if !strings.HasPrefix(afterUnit, inDurationPrefix) {
			return line[:valStart-1] + "[REDACTED]", len(line), true, true
		}
		origStart := valStart + unitEndRel + 1 + len(inDurationPrefix)
		origEndRel := findClosingDoubleQuote(line[origStart:])
		if origEndRel < 0 {
			return line[:valStart-1] + "[REDACTED]", len(line), true, true
		}
		out = line[:valStart-1] + redactedUnknownClause + line[origStart+origEndRel+1:]
		return out, valStart - 1 + len(redactedUnknownClause), true, false
	case unknownUnitRedactedPrefix:
		origEndRel := findClosingDoubleQuote(line[valStart:])
		if origEndRel < 0 {
			return line[:bestIdx+len("time: unknown unit ")] + redactedUnknownClause, len(line), true, true
		}
		out = line[:valStart-1] + "[REDACTED]" + line[valStart+origEndRel+1:]
		return out, valStart - 1 + len("[REDACTED]"), true, false
	default:
		endRel := findClosingDoubleQuote(line[valStart:])
		if endRel < 0 {
			// Go's time.quote never emits raw newlines, so an unclosed quote here means
			// upstream error truncation (e.g. mapstructure wrapTimeParseDurationError) or
			// an unexpected span; fail closed immediately instead of scanning sibling lines.
			return line[:valStart-1] + "[REDACTED]", len(line), true, true
		}
		out = line[:valStart-1] + "[REDACTED]" + line[valStart+endRel+1:]
		return out, valStart - 1 + len("[REDACTED]"), true, false
	}
}

func redactConfmapDurationLine(cur string) (collapsed string, matched bool, ambiguous bool) {
	anyMatched := false
	for searchFrom := 0; searchFrom < len(cur); {
		next, nextPos, hit, ambig := redactEarliestDurationClause(cur, searchFrom)
		if !hit {
			break
		}
		anyMatched = true
		cur = next
		if ambig {
			return cur, true, true
		}
		searchFrom = nextPos
	}
	return cur, anyMatched, false
}

func redactConfmapDurationLines(lines []string, startIdx int) (collapsed string, consumedExtra int, matched bool, ambiguous bool) {
	if startIdx < 0 || startIdx >= len(lines) {
		return "", 0, false, false
	}
	collapsed, matched, ambiguous = redactConfmapDurationLine(lines[startIdx])
	return collapsed, 0, matched, ambiguous
}

func scrubInterpolatedError(rawNode, resolvedNode any, err error) error {
	return scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, err)
}

// scrubInterpolatedErrorWithScope redacts env-resolved operands inside err
// while scoping replacements to the matching config section and path.
// Validator diagnostics are expected to render user-controlled values quoted
// or in parentheses; validators formatting bare "%s" values for interpolated
// strings must handle suppression explicitly at the call site.
func scrubInterpolatedErrorWithScope(scopePrefix []string, rawNode, resolvedNode any, err error) error {
	return scrubInterpolatedErrorWithScopeAndForceLookup(scopePrefix, rawNode, resolvedNode, err, false, nil)
}

func scrubInterpolatedErrorWithScopeAndForce(scopePrefix []string, rawNode, resolvedNode any, err error, forceAll bool) error {
	return scrubInterpolatedErrorWithScopeAndForceLookup(scopePrefix, rawNode, resolvedNode, err, forceAll, nil)
}

func emitPathIdentAndDotTokensWithSets(s string, start int, exactRuns map[string]struct{}, visit func(string)) int {
	i := start
	for i < len(s) && isPathIdentOrDotByte(s[i]) {
		i++
	}
	run := strings.Trim(s[start:i], ".")
	if run != "" {
		visit(run)
		if exactRuns != nil {
			exactRuns[run] = struct{}{}
		}
		if strings.ContainsRune(run, '.') {
			for _, seg := range strings.Split(run, ".") {
				if seg != "" {
					visit(seg)
				}
			}
		}
	}
	return i
}

func visitQuotedTokenBodyWithSets(inner string, sets *lineTokenMatchSets, recordExactRuns bool, visit func(string)) {
	var exactRuns map[string]struct{}
	if sets != nil && recordExactRuns {
		exactRuns = sets.exactRuns
	}
	nextCloseBracket := -2
	for j := 0; j < len(inner); {
		if isPathIdentOrDotByte(inner[j]) {
			j = emitPathIdentAndDotTokensWithSets(inner, j, exactRuns, visit)
			continue
		}
		if inner[j] == '[' {
			if nextCloseBracket != -1 && nextCloseBracket <= j {
				if rel := strings.IndexByte(inner[j+1:], ']'); rel >= 0 {
					nextCloseBracket = j + 1 + rel
				} else {
					nextCloseBracket = -1
				}
			}
			if nextCloseBracket >= 0 {
				if endRel := nextCloseBracket - (j + 1); endRel > 0 {
					bracketed := inner[j+1 : j+1+endRel]
					visit(bracketed)
					if sets != nil && recordExactRuns {
						sets.brackets[bracketed] = struct{}{}
					}
					if trimmed := strings.TrimSpace(bracketed); trimmed != "" && trimmed != bracketed {
						visit(trimmed)
					}
					if strings.HasPrefix(bracketed, `"`) && strings.HasSuffix(bracketed, `"`) {
						if unq, err := strconv.Unquote(bracketed); err == nil && unq != "" {
							visit(unq)
						}
					}
					for k := 0; k < len(bracketed); {
						if isPathIdentOrDotByte(bracketed[k]) {
							k = emitPathIdentAndDotTokensWithSets(bracketed, k, exactRuns, visit)
							continue
						}
						k++
					}
					j += 1 + endRel + 1
					continue
				}
			}
		}
		j++
	}
}

const invalidKeysMarker = "has invalid keys:"

func findUnquotedInvalidKeysMarker(s string) int {
	if !strings.Contains(s, invalidKeysMarker) {
		return -1
	}
	nextCloseBracket := -2
	noMoreDoubleQuote := false
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], invalidKeysMarker) {
			return i
		}
		switch s[i] {
		case '"':
			if noMoreDoubleQuote {
				i++
				continue
			}
			if endRel := findClosingDoubleQuote(s[i+1:]); endRel >= 0 {
				i += 1 + endRel + 1
				continue
			}
			noMoreDoubleQuote = true
			i++
		case '[':
			if nextCloseBracket != -1 && nextCloseBracket <= i {
				if rel := strings.IndexByte(s[i+1:], ']'); rel >= 0 {
					nextCloseBracket = i + 1 + rel
				} else {
					nextCloseBracket = -1
				}
			}
			if nextCloseBracket >= 0 {
				i = nextCloseBracket + 1
				continue
			}
			i++
		case '\'', '`':
			q := s[i]
			j := i + 1
			innerNextClose := nextCloseBracket
			for j < len(s) {
				if s[j] == '[' {
					if innerNextClose != -1 && innerNextClose <= j {
						if rel := strings.IndexByte(s[j+1:], ']'); rel >= 0 {
							innerNextClose = j + 1 + rel
						} else {
							innerNextClose = -1
						}
					}
					if innerNextClose >= 0 {
						j = innerNextClose + 1
						continue
					}
				}
				if s[j] == q {
					break
				}
				j++
			}
			if j < len(s) && s[j] == q {
				nextCloseBracket = innerNextClose
				i = j + 1
				continue
			}
			i++
		default:
			i++
		}
	}
	return -1
}

func extractLineLookupTokens(s string, visit func(string)) {
	extractLineLookupTokensWithSets(s, nil, visit)
}

func extractLineLookupTokensWithSets(s string, sets *lineTokenMatchSets, visit func(string)) {
	var topExactRuns map[string]struct{}
	if sets != nil {
		topExactRuns = sets.exactRuns
	}
	nextCloseBracket := -2
	nextOpenBracket := -2
	noMoreDoubleQuote := false
	for i := 0; i < len(s); {
		if isPathIdentOrDotByte(s[i]) {
			i = emitPathIdentAndDotTokensWithSets(s, i, topExactRuns, visit)
			continue
		}
		switch s[i] {
		case '[':
			if nextCloseBracket != -1 && nextCloseBracket <= i {
				if rel := strings.IndexByte(s[i+1:], ']'); rel >= 0 {
					nextCloseBracket = i + 1 + rel
				} else {
					nextCloseBracket = -1
				}
			}
			if nextOpenBracket != -1 && nextOpenBracket <= i {
				if rel := strings.IndexByte(s[i+1:], '['); rel >= 0 {
					nextOpenBracket = i + 1 + rel
				} else {
					nextOpenBracket = -1
				}
			}
			if nextCloseBracket >= 0 {
				if endRel := nextCloseBracket - (i + 1); endRel > 0 {
					hasNestedOpen := nextOpenBracket > i && nextOpenBracket < nextCloseBracket
					// Skip hashing long nested unclosed '[' prefixes while always
					// emitting innermost brackets and normal bracketed keys in O(N).
					if !hasNestedOpen || endRel <= 128 {
						bracketed := s[i+1 : i+1+endRel]
						visit(bracketed)
						if sets != nil {
							sets.brackets[bracketed] = struct{}{}
						}
						if trimmed := strings.TrimSpace(bracketed); trimmed != "" && trimmed != bracketed {
							visit(trimmed)
						}
					}
				}
			}
			i++
		case '"':
			if noMoreDoubleQuote {
				i++
				continue
			}
			if endRel := findClosingDoubleQuote(s[i+1:]); endRel >= 0 {
				rawTok := s[i : i+1+endRel+1]
				inner := s[i+1 : i+1+endRel]
				if inner != "" {
					visit(inner)
					visitQuotedTokenBodyWithSets(inner, sets, true, visit)
					if strings.ContainsRune(inner, '\\') {
						if unq, err := strconv.Unquote(rawTok); err == nil && unq != "" && unq != inner {
							visit(unq)
							if sets != nil && strconv.Quote(unq) == rawTok {
								sets.quotedUnq[unq] = struct{}{}
							}
							visitQuotedTokenBodyWithSets(unq, sets, false, visit)
						}
					} else if sets != nil && strconv.Quote(inner) == rawTok {
						sets.quotedUnq[inner] = struct{}{}
					}
				}
				i += 1 + endRel + 1
				continue
			}
			noMoreDoubleQuote = true
			i++
		case '\'', '`':
			q := s[i]
			if endRel := strings.IndexByte(s[i+1:], q); endRel >= 0 {
				inner := s[i+1 : i+1+endRel]
				if inner != "" {
					visit(inner)
					if sets != nil && q == '\'' {
						sets.singleQuotes[inner] = struct{}{}
					}
					visitQuotedTokenBodyWithSets(inner, sets, true, visit)
				}
				i += 1 + endRel + 1
				continue
			}
			i++
		default:
			if s[i] != ' ' && s[i] != '\t' && s[i] != ':' && s[i] != ',' && s[i] != '(' && s[i] != ')' && s[i] != ']' {
				start := i
				for i < len(s) && !isPathIdentOrDotByte(s[i]) && s[i] != ' ' && s[i] != '\t' && s[i] != '\'' && s[i] != '"' && s[i] != '`' && s[i] != '[' && s[i] != ']' && s[i] != ',' && s[i] != ':' && s[i] != '(' && s[i] != ')' {
					i++
				}
				if i > start {
					visit(s[start:i])
				} else {
					i++
				}
				continue
			}
			i++
		}
	}
	if idx := findUnquotedInvalidKeysMarker(s); idx >= 0 {
		tail := strings.TrimPrefix(s[idx+len(invalidKeysMarker):], " ")
		if tail != "" {
			for part := range strings.SplitSeq(tail, ", ") {
				if part != "" {
					visit(part)
					if trimmed := strings.TrimSpace(part); trimmed != "" && trimmed != part {
						visit(trimmed)
					}
				}
			}
		}
	}
}

func scrubInterpolatedErrorWithScopeAndForceLookup(scopePrefix []string, rawNode, resolvedNode any, err error, forceAll bool, lookupEnv func(string) (string, bool)) error {
	if err == nil {
		return nil
	}
	var entries []interpolatedFieldRedaction
	var invalidGroups []interpolatedInvalidKeyGroup
	appendInterpolatedErrorEntriesWithOptions(rawNode, resolvedNode, scopePrefix, &entries, &invalidGroups, forceAll, false, lookupEnv)
	if len(entries) == 0 && len(invalidGroups) == 0 {
		return err
	}

	var (
		rootIndices     []int
		columnsIndices  []int
		fallbackIndices []int
	)
	byLeafKey := make(map[string][]int, len(entries))
	for i, e := range entries {
		switch {
		case len(e.parts) == 0:
			rootIndices = append(rootIndices, i)
		case len(e.parts) >= 2 && e.leafKey == "columns":
			columnsIndices = append(columnsIndices, i)
		case e.leafKey == "" ||
			strings.ContainsAny(e.leafKey, "\n'\"[],") ||
			!utf8.ValidString(e.leafKey) ||
			strings.TrimSpace(e.leafKey) == "":
			fallbackIndices = append(fallbackIndices, i)
		default:
			byLeafKey[e.leafKey] = append(byLeafKey[e.leafKey], i)
			if trimmedKey := strings.TrimSpace(e.leafKey); trimmedKey != "" && trimmedKey != e.leafKey {
				byLeafKey[trimmedKey] = append(byLeafKey[trimmedKey], i)
			}
		}
	}

	type replacementPair struct {
		target string
		repl   string
	}
	lines := strings.Split(err.Error(), "\n")
	blockScope := slices.Clone(scopePrefix)
	outLines := make([]string, 0, len(lines))
	changed := false
	var (
		keyLineIdx     *invalidKeyLineIndex
		groupMask      []uint64
		groupMaskGen   uint64
		matchingGroups []interpolatedInvalidKeyGroup
	)
	if len(invalidGroups) > 0 {
		groupMask = make([]uint64, len(invalidGroups))
	}
	var queuedLines []string
	for li := 0; len(queuedLines) > 0 || li < len(lines); {
		var (
			line        string
			fromQueue   bool
			curIdx      int
			nextContIdx int
		)
		if len(queuedLines) > 0 {
			fromQueue = true
			line = queuedLines[0]
			queuedLines = queuedLines[1:]
			nextContIdx = li
		} else {
			curIdx = li
			line = lines[li]
			nextContIdx = li + 1
		}
		var lineScope []string
		blockScope, lineScope = updateErrorBlockAndLineScope(line, scopePrefix, blockScope)

		origLine := line
		multiConsumed := false
		searchLine := line
		if invalidIdx := findUnquotedInvalidKeysMarker(line); invalidIdx >= 0 && strings.HasSuffix(strings.TrimSpace(line[:invalidIdx]), "'") {
			invalidHead := line[:invalidIdx]
			groupMaskGen++
			matchingGroups = matchingGroups[:0]
			anyGroupMaxNL := false
			for gi, grp := range invalidGroups {
				if ancestorsMatchScope(grp.parts, invalidHead, lineScope) {
					matchingGroups = append(matchingGroups, grp)
					groupMask[gi] = groupMaskGen
					if grp.maxKeyNewlines > 0 {
						anyGroupMaxNL = true
					}
				}
			}
			if anyGroupMaxNL && keyLineIdx == nil {
				keyLineIdx = buildInvalidKeyLineIndex(lines, 0, invalidGroups)
			}
			var (
				replacedSpan string
				extraLines   int
				hitInvalid   bool
			)
			if !fromQueue {
				replacedSpan, extraLines, hitInvalid = redactInvalidKeyListSpanWithIndex(lines, curIdx, matchingGroups, keyLineIdx, groupMask, groupMaskGen)
			} else {
				replacedSpan, extraLines, hitInvalid = redactInvalidKeyListSpanWithTail(line, queuedLines, lines, nextContIdx, matchingGroups, keyLineIdx, groupMask, groupMaskGen)
			}
			if hitInvalid {
				// Group matching already redacted the invalid-key span in O(K);
				// restrict token lookup to the header so thousands of keys never trigger O(K^2) scans.
				searchLine = invalidHead
				line = replacedSpan
				changed = true
				if extraLines > 0 {
					multiConsumed = true
					switch {
					case !fromQueue:
						nextContIdx = curIdx + 1 + extraLines
					case extraLines <= len(queuedLines):
						queuedLines = queuedLines[extraLines:]
					default:
						nextContIdx += extraLines - len(queuedLines)
						queuedLines = nil
					}
				}
			}
		}

		var sets *lineTokenMatchSets
		if searchLine == line && len(line) > 0 {
			sets = &lineTokenMatchSets{
				quotedUnq:    make(map[string]struct{}),
				brackets:     make(map[string]struct{}),
				singleQuotes: make(map[string]struct{}),
				exactRuns:    make(map[string]struct{}),
				ancestorsOK:  make(map[string]bool),
			}
		}
		candSet := make(map[int]struct{})
		var candIndices []int
		recordCandidate := func(idx int) {
			if _, dup := candSet[idx]; dup {
				return
			}
			candSet[idx] = struct{}{}
			candIndices = append(candIndices, idx)
		}
		for _, idx := range rootIndices {
			recordCandidate(idx)
		}
		for _, idx := range columnsIndices {
			recordCandidate(idx)
		}
		for _, idx := range fallbackIndices {
			recordCandidate(idx)
		}
		extractLineLookupTokensWithSets(searchLine, sets, func(tok string) {
			for _, idx := range byLeafKey[tok] {
				recordCandidate(idx)
			}
		})
		var matchedIndices []int
		for _, idx := range candIndices {
			if entryMatchesLineWithSets(entries[idx], line, lineScope, sets) {
				matchedIndices = append(matchedIndices, idx)
			}
		}
		slices.Sort(matchedIndices)

		seenTargets := make(map[string]struct{})
		seenLeaves := make(map[string]struct{})
		var matchedPairs []replacementPair
		var matchedLeafKeys []string
		for _, idx := range matchedIndices {
			entry := entries[idx]
			if entry.leafKey != "" {
				if _, dup := seenLeaves[entry.leafKey]; !dup {
					seenLeaves[entry.leafKey] = struct{}{}
					matchedLeafKeys = append(matchedLeafKeys, entry.leafKey)
				}
			}
			for i := 0; i < len(entry.replacements); i += 2 {
				tgt := entry.replacements[i]
				if _, dup := seenTargets[tgt]; dup {
					continue
				}
				seenTargets[tgt] = struct{}{}
				matchedPairs = append(matchedPairs, replacementPair{
					target: tgt,
					repl:   entry.replacements[i+1],
				})
			}
		}

		slices.SortFunc(matchedPairs, func(a, b replacementPair) int {
			if len(a.target) != len(b.target) {
				return cmp.Compare(len(b.target), len(a.target))
			}
			return strings.Compare(a.target, b.target)
		})
		var multilinePairs []replacementPair
		var singleLinePairs []replacementPair
		for _, p := range matchedPairs {
			if strings.Contains(p.target, "\n") {
				multilinePairs = append(multilinePairs, p)
			} else {
				singleLinePairs = append(singleLinePairs, p)
			}
		}

		// Run exact multiline and single-line replacements first so spoofed markers
		// inside a known interpolated value (such as "' value expected ",
		// "for '<leaf>': got '...' value expected ", or "time: unknown unit / invalid duration")
		// are consumed cleanly before structural span redactors run.
		availLines := len(queuedLines) + max(0, len(lines)-nextContIdx)
		if len(multilinePairs) > 0 && availLines > 0 {
			maxSpan := 0
			for _, p := range multilinePairs {
				firstLine, _, _ := strings.Cut(p.target, "\n")
				if strings.Contains(line, firstLine) {
					maxSpan = max(maxSpan, strings.Count(p.target, "\n"))
				}
			}
			if maxSpan > 0 {
				qUsed := min(len(queuedLines), maxSpan)
				lUsed := min(max(0, len(lines)-nextContIdx), maxSpan-qUsed)
				spanParts := make([]string, 0, 1+qUsed+lUsed)
				spanParts = append(spanParts, line)
				spanParts = append(spanParts, queuedLines[:qUsed]...)
				spanParts = append(spanParts, lines[nextContIdx:nextContIdx+lUsed]...)
				orderedMulti := make([]string, 0, len(multilinePairs)*2)
				for _, p := range multilinePairs {
					orderedMulti = append(orderedMulti, p.target, p.repl)
				}
				joinedSpan := strings.Join(spanParts, "\n")
				replacedSpan := strings.NewReplacer(orderedMulti...).Replace(joinedSpan)
				if replacedSpan != joinedSpan {
					changed = true
					multiConsumed = true
					replacedParts := strings.Split(replacedSpan, "\n")
					line = replacedParts[0]
					nextContIdx += lUsed
					if len(replacedParts) == 1 {
						queuedLines = queuedLines[qUsed:]
					} else {
						nextQ := make([]string, 0, len(replacedParts)-1+len(queuedLines)-qUsed)
						nextQ = append(nextQ, replacedParts[1:]...)
						nextQ = append(nextQ, queuedLines[qUsed:]...)
						queuedLines = nextQ
					}
				}
			}
		}

		if len(singleLinePairs) > 0 {
			ordered := make([]string, 0, len(singleLinePairs)*2)
			for _, p := range singleLinePairs {
				ordered = append(ordered, p.target, p.repl)
			}
			if replaced := strings.NewReplacer(ordered...).Replace(line); replaced != line {
				line = replaced
				changed = true
			}
		}

		// Collapse remaining confmap "got '...' value expected " and
		// "time: ... duration \"...\"" spans within genuine confmap error blocks.
		collapsed, tailConsumed, matchedGot, ambiguousGot := redactConfmapGotExpectedLinesFrom(line, queuedLines, lines, nextContIdx, matchedLeafKeys)
		if ambiguousGot {
			return errors.New("decoding collector config failed (redacted interpolated value)")
		}
		if matchedGot && tailConsumed > 0 {
			changed = true
			multiConsumed = true
			line = collapsed
			if tailConsumed <= len(queuedLines) {
				queuedLines = queuedLines[tailConsumed:]
			} else {
				nextContIdx += tailConsumed - len(queuedLines)
				queuedLines = nil
			}
		} else if matchedGot {
			line = collapsed
		}

		if len(matchedPairs) > 0 || len(matchedLeafKeys) > 0 {
			durCollapsed, durMatched, durAmbig := redactConfmapDurationLine(line)
			if durAmbig || (!durMatched && len(multilinePairs) > 0 && strings.HasSuffix(strings.TrimSpace(line), "time: invalid duration")) {
				return errors.New("decoding collector config failed (redacted interpolated value)")
			}
			if durMatched {
				line = durCollapsed
			}
		}

		if line != origLine || multiConsumed {
			changed = true
		}
		outLines = append(outLines, line)
		li = nextContIdx
	}
	if !changed {
		return err
	}
	return errors.New(strings.Join(outLines, "\n"))
}

func validateCollectorWriteLimits(w bigqueryexporter.WriteConfig, mask collectorWriteInterpMask) error {
	if w.StreamPoolSize < 1 || w.StreamPoolSize > 16 {
		if mask.streamPoolSize {
			return errors.New("effective write.stream_pool_size must be between 1 and 16")
		}
		return fmt.Errorf("effective write.stream_pool_size %d must be between 1 and 16", w.StreamPoolSize)
	}
	if w.ConnectionPoolSize < 1 || w.ConnectionPoolSize > 16 {
		if mask.connectionPoolSize {
			return errors.New("effective write.connection_pool_size must be between 1 and 16")
		}
		return fmt.Errorf("effective write.connection_pool_size %d must be between 1 and 16", w.ConnectionPoolSize)
	}
	if w.MaxInflightRequests < 1 || w.MaxInflightRequests > MaxBenchmarkInflightRequests {
		if mask.maxInflightRequests {
			return fmt.Errorf("effective write.max_inflight_requests must be between 1 and %d", MaxBenchmarkInflightRequests)
		}
		return fmt.Errorf("effective write.max_inflight_requests %d must be between 1 and %d", w.MaxInflightRequests, MaxBenchmarkInflightRequests)
	}
	if w.MaxRequestBytes <= 0 {
		if mask.maxRequestBytes {
			return errors.New("effective write.max_request_bytes must be > 0")
		}
		return fmt.Errorf("effective write.max_request_bytes %d must be > 0", w.MaxRequestBytes)
	}
	if w.Compression != "" && w.Compression != "gzip" {
		if mask.compression {
			return errors.New(`write.compression must be empty or "gzip"`)
		}
		return fmt.Errorf(`write.compression %q must be empty or "gzip"`, w.Compression)
	}
	return nil
}

const (
	invalidExporterIDPlaceholder    = "<invalid-exporter-id>"
	interpolatedExporterPlaceholder = "<interpolated-exporter>"
)

func isExporterRedactionSubtree(parts []string) bool {
	return len(parts) == 3 &&
		strings.EqualFold(parts[0], "exporters") &&
		strings.EqualFold(parts[2], "redaction")
}

func isExporterBlockedValuePatternsSubtree(parts []string) bool {
	return len(parts) == 4 &&
		strings.EqualFold(parts[0], "exporters") &&
		strings.EqualFold(parts[2], "redaction") &&
		strings.EqualFold(parts[3], "blocked_value_patterns")
}

func safeExporterIDLabel(rawID string) string {
	if canonical, ok := canonicalComponentID(rawID); ok {
		return canonical
	}
	return invalidExporterIDPlaceholder
}

func safeExporterRedactionPath(parts []string) string {
	return "exporters." + safeExporterIDLabel(parts[1]) + ".redaction"
}

func safeExporterBlockedValuePatternsPath(parts []string) string {
	return safeExporterRedactionPath(parts) + ".blocked_value_patterns"
}

func appendNonEmptyConfmapSegments(parts []string, key string) []string {
	flat := make([]string, 0, len(parts)+4)
	flat = append(flat, parts...)
	for _, seg := range strings.Split(key, "::") {
		if seg != "" {
			flat = append(flat, seg)
		}
	}
	return flat
}

func rejectDelimiterKeyWithOptions(parts []string, key, redactionErrPrefix string, redactKeys bool) error {
	if !strings.Contains(key, "::") {
		return nil
	}
	// Check whether splitting non-empty confmap "::" segments lands inside or on an
	// exporter's blocked_value_patterns subtree (case-insensitively, including an empty
	// exporter ID such as "exporters::::redaction::blocked_value_patterns::SECRET")
	// and redact any key names.
	flat := appendNonEmptyConfmapSegments(parts, key)
	if len(flat) >= 4 && isExporterBlockedValuePatternsSubtree(flat[:4]) {
		blockedPath := safeExporterBlockedValuePatternsPath(flat[:4])
		if redactionErrPrefix != "" {
			blockedPath = redactionErrPrefix + ".blocked_value_patterns"
		}
		return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", blockedPath)
	}
	if len(flat) >= 3 &&
		strings.EqualFold(flat[0], "exporters") &&
		strings.EqualFold(flat[1], "redaction") &&
		strings.EqualFold(flat[2], "blocked_value_patterns") {
		return fmt.Errorf("collector config at exporters.%s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", invalidExporterIDPlaceholder)
	}
	if redactKeys {
		if redactionErrPrefix != "" {
			return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", redactionErrPrefix)
		}
		return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", strings.Join(parts, "."))
	}
	if redactionErrPrefix != "" {
		return fmt.Errorf("collector config key %q (at %s.%s) contains unsupported confmap path delimiter \"::\"", key, redactionErrPrefix, key)
	}
	childParts := appendConfigPathComponent(parts, key)
	return fmt.Errorf("collector config key %q (at %s) contains unsupported confmap path delimiter \"::\"", key, strings.Join(childParts, "."))
}

type yamlMapEntry struct {
	key string
	val any
}

func sortedYAMLMapEntries(node any) ([]yamlMapEntry, bool) {
	switch m := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		entries := make([]yamlMapEntry, len(keys))
		for i, k := range keys {
			entries[i] = yamlMapEntry{key: k, val: m[k]}
		}
		return entries, true
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(m)
		entries := make([]yamlMapEntry, len(items))
		for i, item := range items {
			entries[i] = yamlMapEntry{key: item.strKey, val: item.val}
		}
		return entries, true
	default:
		return nil, false
	}
}

func rejectBlockedValuePatternsConfmapDelimiterKeys(node any, safePath string) error {
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if strings.Contains(e.key, "::") {
				return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", safePath)
			}
			if err := rejectBlockedValuePatternsConfmapDelimiterKeys(e.val, safePath); err != nil {
				return err
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		for i, elem := range seq {
			if err := rejectBlockedValuePatternsConfmapDelimiterKeys(elem, fmt.Sprintf("%s[%d]", safePath, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func rejectExporterBlockedPatternsNodeDelimiterKeys(node any, exporterID, safePath string) error {
	if exporterID == "" || !isBigQueryComponentID(exporterID) {
		// Preserve non-BigQuery exporter shape relaxation while never echoing
		// map keys from blocked_value_patterns subtrees in delimiter errors.
		return rejectBlockedValuePatternsConfmapDelimiterKeys(node, safePath)
	}
	switch m := node.(type) {
	case map[string]any, map[any]any:
		return fmt.Errorf("reading %s: expected YAML sequence of strings, got map", safePath)
	case []any:
		for i, elem := range m {
			if _, ok := elem.(string); !ok {
				return fmt.Errorf("%s[%d]: expected string, got %s", safePath, i, describeYAMLValueKind(elem))
			}
		}
		return nil
	default:
		return nil
	}
}

func rejectRedactionNodeDelimiterKeysWithOptions(node any, rawExporterID, safeRedactionPath string, partsFallback []string, allowExporterNamedRedaction, redactKeys bool) error {
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if strings.Contains(e.key, "::") {
				segs := appendNonEmptyConfmapSegments(nil, e.key)
				if len(segs) >= 1 && strings.EqualFold(segs[0], "blocked_value_patterns") {
					return fmt.Errorf("collector config at %s.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", safeRedactionPath)
				}
				if allowExporterNamedRedaction && len(segs) >= 2 && strings.EqualFold(segs[0], "redaction") && strings.EqualFold(segs[1], "blocked_value_patterns") {
					return fmt.Errorf("collector config at %s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", safeRedactionPath)
				}
				if redactKeys {
					return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", safeRedactionPath)
				}
				return fmt.Errorf("collector config key %q (at %s.%s) contains unsupported confmap path delimiter \"::\"", e.key, safeRedactionPath, e.key)
			}
			nextParts := partsFallback
			nextRedactionPath := safeRedactionPath
			if !redactKeys {
				nextParts = appendConfigPathComponent(partsFallback, e.key)
				nextRedactionPath = safeRedactionPath + "." + e.key
			}
			if strings.EqualFold(e.key, "blocked_value_patterns") {
				if err := rejectExporterBlockedPatternsNodeDelimiterKeys(e.val, rawExporterID, safeRedactionPath+".blocked_value_patterns"); err != nil {
					return err
				}
				continue
			}
			if allowExporterNamedRedaction && strings.EqualFold(e.key, "redaction") {
				if err := rejectRedactionNodeDelimiterKeysWithOptions(e.val, "redaction", safeRedactionPath+".redaction", appendConfigPathComponent(partsFallback, "redaction"), false, redactKeys); err != nil {
					return err
				}
				continue
			}
			if redactKeys {
				nextRedactionPath = safeRedactionPath
			}
			_ = nextRedactionPath
			if err := rejectConfmapDelimiterKeysWithOptions(e.val, nextParts, redactKeys); err != nil {
				return err
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		for i, elem := range seq {
			nextFallback := slices.Clone(partsFallback)
			if len(nextFallback) > 0 && !redactKeys {
				nextFallback[len(nextFallback)-1] = fmt.Sprintf("%s[%d]", nextFallback[len(nextFallback)-1], i)
			}
			nextPath := safeRedactionPath
			if !redactKeys {
				nextPath = fmt.Sprintf("%s[%d]", safeRedactionPath, i)
			}
			if err := rejectRedactionNodeDelimiterKeysWithOptions(elem, rawExporterID, nextPath, nextFallback, allowExporterNamedRedaction, redactKeys); err != nil {
				return err
			}
		}
	}
	return nil
}

func rejectExporterBodyDelimiterKeys(node any, rawExporterID, safeExporterPath string, partsPrefix []string) error {
	return rejectExporterBodyDelimiterKeysWithOptions(node, rawExporterID, safeExporterPath, partsPrefix, false)
}

func rejectExporterBodyDelimiterKeysWithOptions(node any, rawExporterID, safeExporterPath string, partsPrefix []string, redactKeys bool) error {
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if strings.Contains(e.key, "::") {
				segs := appendNonEmptyConfmapSegments(nil, e.key)
				if len(segs) >= 2 && strings.EqualFold(segs[0], "redaction") && strings.EqualFold(segs[1], "blocked_value_patterns") {
					return fmt.Errorf("collector config at %s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", safeExporterPath)
				}
				if redactKeys {
					return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", safeExporterPath)
				}
				return fmt.Errorf("collector config key %q (at %s.%s) contains unsupported confmap path delimiter \"::\"", e.key, safeExporterPath, e.key)
			}
			if strings.EqualFold(e.key, "redaction") {
				if err := rejectRedactionNodeDelimiterKeysWithOptions(e.val, rawExporterID, safeExporterPath+".redaction", appendConfigPathComponent(partsPrefix, "redaction"), false, redactKeys); err != nil {
					return err
				}
				continue
			}
			nextParts := partsPrefix
			if !redactKeys {
				nextParts = appendConfigPathComponent(partsPrefix, e.key)
			}
			if err := rejectConfmapDelimiterKeysWithOptions(e.val, nextParts, redactKeys); err != nil {
				return err
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		for i, elem := range seq {
			nextParts := slices.Clone(partsPrefix)
			if len(nextParts) > 0 && !redactKeys {
				nextParts[len(nextParts)-1] = fmt.Sprintf("%s[%d]", nextParts[len(nextParts)-1], i)
			}
			nextPath := safeExporterPath
			if !redactKeys {
				nextPath = fmt.Sprintf("%s[%d]", safeExporterPath, i)
			}
			if err := rejectExporterBodyDelimiterKeysWithOptions(elem, rawExporterID, nextPath, nextParts, redactKeys); err != nil {
				return err
			}
		}
	}
	return nil
}

func rejectExportersListDelimiterKeys(node any, pathPrefix string) error {
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if strings.Contains(e.key, "::") {
				segs := appendNonEmptyConfmapSegments(nil, e.key)
				switch {
				case len(segs) >= 2 && strings.EqualFold(segs[0], "redaction") && strings.EqualFold(segs[1], "blocked_value_patterns"):
					return fmt.Errorf("collector config at %s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", pathPrefix)
				case len(segs) >= 3 && strings.EqualFold(segs[1], "redaction") && strings.EqualFold(segs[2], "blocked_value_patterns"):
					return fmt.Errorf("collector config at %s.%s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", pathPrefix, safeExporterIDLabel(segs[0]))
				case len(segs) >= 1 && strings.EqualFold(segs[0], "blocked_value_patterns"):
					return fmt.Errorf("collector config at %s.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", pathPrefix)
				default:
					return fmt.Errorf("collector config key %q (at %s.%s) contains unsupported confmap path delimiter \"::\"", e.key, pathPrefix, e.key)
				}
			}
			switch {
			case strings.EqualFold(e.key, "redaction"):
				expLabel := safeExporterIDLabel(e.key)
				if err := rejectRedactionNodeDelimiterKeysWithOptions(e.val, "", pathPrefix+"."+expLabel, []string{pathPrefix, expLabel}, true, false); err != nil {
					return err
				}
			case strings.EqualFold(e.key, "blocked_value_patterns"):
				if err := rejectBlockedValuePatternsConfmapDelimiterKeys(e.val, pathPrefix+".blocked_value_patterns"); err != nil {
					return err
				}
			default:
				expLabel := safeExporterIDLabel(e.key)
				if err := rejectExporterBodyDelimiterKeys(e.val, e.key, pathPrefix+"."+expLabel, []string{pathPrefix, expLabel}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		for i, elem := range seq {
			if err := rejectExportersListDelimiterKeys(elem, fmt.Sprintf("%s[%d]", pathPrefix, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func appendConfigPathComponent(parts []string, component string) []string {
	next := make([]string, len(parts)+1)
	copy(next, parts)
	next[len(parts)] = component
	return next
}

func rejectConfmapDelimiterKeys(node any, parts []string) error {
	return rejectConfmapDelimiterKeysWithOptions(node, parts, false)
}

func rejectConfmapDelimiterKeysWithOptions(node any, parts []string, redactKeys bool) error {
	if isExporterBlockedValuePatternsSubtree(parts) {
		return rejectExporterBlockedPatternsNodeDelimiterKeys(node, parts[1], safeExporterBlockedValuePatternsPath(parts))
	}
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if err := rejectDelimiterKeyWithOptions(parts, e.key, "", redactKeys); err != nil {
				return err
			}
			nextParts := parts
			if !redactKeys {
				nextParts = appendConfigPathComponent(parts, e.key)
			}
			if err := rejectConfmapDelimiterKeysWithOptions(e.val, nextParts, redactKeys); err != nil {
				return err
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		if len(parts) == 1 && strings.EqualFold(parts[0], "exporters") {
			return rejectExportersListDelimiterKeys(seq, "exporters")
		}
		if isExporterRedactionSubtree(parts) {
			safeRedactionBase := safeExporterRedactionPath(parts)
			for i, elem := range seq {
				elemParts := slices.Clone(parts)
				if len(elemParts) > 0 && !redactKeys {
					elemParts[len(elemParts)-1] = fmt.Sprintf("%s[%d]", parts[len(parts)-1], i)
				}
				nextPath := safeRedactionBase
				if !redactKeys {
					nextPath = fmt.Sprintf("%s[%d]", safeRedactionBase, i)
				}
				if err := rejectRedactionNodeDelimiterKeysWithOptions(elem, parts[1], nextPath, elemParts, false, redactKeys); err != nil {
					return err
				}
			}
			return nil
		}
		for i, elem := range seq {
			elemParts := slices.Clone(parts)
			if !redactKeys {
				if len(elemParts) == 0 {
					elemParts = []string{fmt.Sprintf("[%d]", i)}
				} else {
					elemParts[len(elemParts)-1] = fmt.Sprintf("%s[%d]", elemParts[len(elemParts)-1], i)
				}
			}
			if err := rejectConfmapDelimiterKeysWithOptions(elem, elemParts, redactKeys); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewriteCollectorLoopbackConfig(rawYAML []byte, cfg RunnerConfig, signal string, ep collectorEndpointOverride) ([]byte, collectorRewriteMeta, error) {
	var meta collectorRewriteMeta
	lookupEnv := collectorEnvLookup(cfg.MaxProcs)
	var rawDoc any
	if err := yaml.Unmarshal(rawYAML, &rawDoc); err != nil {
		return nil, meta, fmt.Errorf("parsing collector YAML config: %w", sanitizeCollectorYAMLParseError(err))
	}
	if err := rejectCollidingYAMLMapKeys(rawDoc, "collector YAML config", false); err != nil {
		return nil, meta, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return nil, meta, fmt.Errorf("parsing collector YAML config: %w", sanitizeCollectorYAMLParseError(err))
	}
	if len(doc) == 0 {
		return nil, meta, errors.New("collector YAML config is empty")
	}
	if err := rejectConfmapDelimiterKeys(doc, nil); err != nil {
		return nil, meta, err
	}
	if signal == "" {
		signal = "logs"
	}

	svc, err := ensureInlineYAMLSubmap(doc, "service", "service")
	if err != nil {
		return nil, meta, err
	}
	pipelines, err := ensureInlineYAMLSubmap(svc, "pipelines", "service.pipelines")
	if err != nil {
		return nil, meta, err
	}
	procMap, err := optionalInlineYAMLSubmap(doc, "processors", "processors")
	if err != nil {
		return nil, meta, err
	}

	var matched []string
	for k := range pipelines {
		if k == signal || strings.HasPrefix(k, signal+"/") {
			matched = append(matched, k)
		}
	}
	slices.Sort(matched)

	switch len(matched) {
	case 0:
		if len(pipelines) > 0 {
			found := make([]string, 0, len(pipelines))
			for k := range pipelines {
				found = append(found, k)
			}
			slices.Sort(found)
			return nil, meta, fmt.Errorf("collector config defines no %q pipeline (found %v)", signal, found)
		}
		return nil, meta, fmt.Errorf("collector config defines no %q pipeline (service.pipelines is empty)", signal)
	case 1:
		meta.activePipelineKey = matched[0]
		for k := range pipelines {
			if k != meta.activePipelineKey {
				delete(pipelines, k)
			}
		}
	default:
		return nil, meta, fmt.Errorf("collector config defines multiple %q pipelines (%v); keep a single pipeline for the benchmarked signal", signal, matched)
	}

	activePipe, err := ensureInlineYAMLSubmap(pipelines, meta.activePipelineKey, "service.pipelines."+meta.activePipelineKey)
	if err != nil {
		return nil, meta, err
	}
	procIDs, err := extractYAMLStringSlice(activePipe["processors"])
	if err != nil {
		return nil, meta, fmt.Errorf("reading processors for collector pipeline %q: %w", meta.activePipelineKey, err)
	}
	if len(procIDs) > 0 {
		if procMap == nil {
			return nil, meta, fmt.Errorf("collector pipeline %q references undefined processor %q (processors section is missing)", meta.activePipelineKey, procIDs[0])
		}
		for _, id := range procIDs {
			if _, exists := procMap[id]; !exists {
				defined := make([]string, 0, len(procMap))
				for k := range procMap {
					defined = append(defined, k)
				}
				slices.Sort(defined)
				return nil, meta, fmt.Errorf("collector pipeline %q references undefined processor %q (defined processors: %v)", meta.activePipelineKey, id, defined)
			}
		}
	}
	sawBatch := false
	for _, id := range procIDs {
		if id != "batch" && !strings.HasPrefix(id, "batch/") {
			continue
		}
		procTimeout := 200 * time.Millisecond
		procSendSize := 8192
		if rawProcCfg, hasProcCfg := procMap[id]; hasProcCfg && rawProcCfg != nil {
			procCfg, ok := rawProcCfg.(map[string]any)
			if !ok {
				return nil, meta, fmt.Errorf("collector processor %q must be an inline YAML map, got %T", id, rawProcCfg)
			}
			if rawT, hasT := procCfg["timeout"]; hasT && rawT != nil {
				tStr, isStr := rawT.(string)
				if !isStr {
					return nil, meta, fmt.Errorf("collector processor %q timeout must be a duration string, got %T", id, rawT)
				}
				hasInterpolatedT := hasUnescapedConfmapInterpolation(tStr)
				if strings.Contains(tStr, "$") {
					resolvedT, rErr := resolveCollectorEnvStringWithOptions(tStr, lookupEnv, hasInterpolatedT)
					if rErr != nil {
						return nil, meta, fmt.Errorf("resolving collector processor %q timeout: %w", id, rErr)
					}
					tStr = resolvedT
				}
				parsedT, pErr := time.ParseDuration(strings.TrimSpace(tStr))
				if pErr != nil {
					if hasInterpolatedT {
						return nil, meta, fmt.Errorf("parsing collector processor %q timeout: invalid duration", id)
					}
					return nil, meta, fmt.Errorf("parsing collector processor %q timeout %q: %w", id, tStr, pErr)
				}
				if parsedT < 0 {
					if hasInterpolatedT {
						return nil, meta, fmt.Errorf("collector processor %q timeout must be >= 0", id)
					}
					return nil, meta, fmt.Errorf("collector processor %q timeout %q must be >= 0", id, tStr)
				}
				procTimeout = parsedT
			}
			if rawS, hasS := procCfg["send_batch_size"]; hasS && rawS != nil {
				if sStr, isStr := rawS.(string); isStr && hasUnescapedConfmapInterpolation(sStr) {
					resolvedS, rErr := resolveCollectorEnvStringWithOptions(sStr, lookupEnv, true)
					if rErr != nil {
						return nil, meta, fmt.Errorf("resolving collector processor %q send_batch_size: %w", id, rErr)
					}
					n, sErr := strconv.Atoi(strings.TrimSpace(resolvedS))
					if sErr != nil || n < 0 {
						return nil, meta, fmt.Errorf("parsing collector processor %q send_batch_size: expected non-negative integer", id)
					}
					procSendSize = n
				} else {
					parsedS, sErr := parseYAMLNonNegativeInt(rawS)
					if sErr != nil {
						return nil, meta, fmt.Errorf("parsing collector processor %q send_batch_size: %w", id, sErr)
					}
					procSendSize = parsedS
				}
			}
		}
		meta.batchProcessorTimeout = max(meta.batchProcessorTimeout, procTimeout)
		if !sawBatch {
			meta.batchProcessorSendSize = procSendSize
			sawBatch = true
		} else if procSendSize > meta.batchProcessorSendSize {
			meta.batchProcessorSendSize = procSendSize
		}
	}

	if procMap != nil {
		activeProcs := make(map[string]struct{}, len(procIDs))
		for _, id := range procIDs {
			activeProcs[id] = struct{}{}
		}
		for k := range procMap {
			if _, used := activeProcs[k]; !used {
				delete(procMap, k)
			}
		}
		if len(procMap) == 0 {
			delete(doc, "processors")
		}
	}

	var (
		exporterIDs                 []string
		hasListInterpolatedExporter bool
	)
	if rawExpStr, isStr := activePipe["exporters"].(string); isStr && hasUnescapedConfmapInterpolation(rawExpStr) {
		hasListInterpolatedExporter = true
		exporterIDs, err = resolveCollectorStringSliceWithConfmap(rawExpStr, lookupEnv)
		if err != nil {
			return nil, meta, fmt.Errorf("reading exporters for collector pipeline %q: %w", meta.activePipelineKey, err)
		}
	} else {
		exporterIDs, err = extractYAMLStringSlice(activePipe["exporters"])
		if err != nil {
			return nil, meta, fmt.Errorf("reading exporters for collector pipeline %q: %w", meta.activePipelineKey, err)
		}
	}
	if len(exporterIDs) != 1 {
		safeIDs := make([]string, len(exporterIDs))
		for i, id := range exporterIDs {
			if hasListInterpolatedExporter || hasUnescapedConfmapInterpolation(id) {
				safeIDs[i] = interpolatedExporterPlaceholder
			} else {
				safeIDs[i] = id
			}
		}
		return nil, meta, fmt.Errorf("collector pipeline %q must configure exactly 1 bigquery exporter for single-sink accounting, got %d (%v)", meta.activePipelineKey, len(exporterIDs), safeIDs)
	}
	rawExporterID := exporterIDs[0]
	hasInterpolatedExporter := hasListInterpolatedExporter || hasUnescapedConfmapInterpolation(rawExporterID)
	resolvedExporterID := rawExporterID
	if !hasListInterpolatedExporter && (hasInterpolatedExporter || strings.Contains(rawExporterID, "$$")) {
		var rErr error
		resolvedExporterID, rErr = resolveCollectorScalarWithConfmap(rawExporterID, lookupEnv)
		if rErr != nil {
			return nil, meta, fmt.Errorf("resolving exporter for collector pipeline %q: %w", meta.activePipelineKey, rErr)
		}
	}
	activeExpID, validExpID := parseComponentID(resolvedExporterID)
	if !validExpID || activeExpID.Type().String() != "bigquery" {
		if hasInterpolatedExporter {
			return nil, meta, fmt.Errorf("collector pipeline %q references unsupported or invalid bigquery exporter", meta.activePipelineKey)
		}
		return nil, meta, fmt.Errorf("collector pipeline %q references unsupported non-bigquery exporter %q", meta.activePipelineKey, resolvedExporterID)
	}
	meta.activeExporterID = activeExpID.String()
	diagExporterID := meta.activeExporterID
	if hasInterpolatedExporter {
		diagExporterID = interpolatedExporterPlaceholder
	}
	meta.activeExporterDiagnosticID = diagExporterID

	exportersMap, err := optionalInlineYAMLSubmap(doc, "exporters", "exporters")
	if err != nil {
		return nil, meta, err
	}
	if exportersMap == nil {
		if hasInterpolatedExporter {
			return nil, meta, fmt.Errorf("collector pipeline %q references undefined exporter %s (exporters section is missing)", meta.activePipelineKey, interpolatedExporterPlaceholder)
		}
		return nil, meta, fmt.Errorf("collector pipeline %q references undefined exporter %q (exporters section is missing)", meta.activePipelineKey, meta.activeExporterID)
	}
	exporterDiagLabel := func(rawKey string) string {
		if hasInterpolatedExporter && sameComponentID(rawKey, meta.activeExporterID) {
			return interpolatedExporterPlaceholder
		}
		return rawKey
	}
	seenExporterIDs := make(map[component.ID]string, len(exportersMap))
	envSourcedExporters := make(map[string]bool)
	envSourcedConfs := make(map[string]*confmap.Conf)
	envSQNullSizers := make(map[string]collectorSQConfmapNullSizers)
	expandedExporters := make(map[string]any, len(exportersMap))
	exporterKeys := make([]string, 0, len(exportersMap))
	for k := range exportersMap {
		exporterKeys = append(exporterKeys, k)
	}
	slices.Sort(exporterKeys)
	for _, k := range exporterKeys {
		diagKey := exporterDiagLabel(k)
		expID, valid := parseComponentID(k)
		if !valid {
			return nil, meta, fmt.Errorf("collector exporter %q has invalid component ID", diagKey)
		}
		canonical := expID.String()
		diagCanonical := exporterDiagLabel(canonical)
		if prev, dup := seenExporterIDs[expID]; dup {
			return nil, meta, fmt.Errorf("collector config defines duplicate exporters (%q and %q) normalizing to %q", exporterDiagLabel(prev), diagKey, diagCanonical)
		}
		seenExporterIDs[expID] = k
		rawExp := exportersMap[k]
		bodyFromEnv := false
		if rawStr, isStr := rawExp.(string); isStr && hasUnescapedConfmapInterpolation(rawStr) {
			resolvedConf, confErr := resolveInlineConfmap("exporter", rawStr, lookupEnv)
			if confErr != nil {
				return nil, meta, fmt.Errorf("resolving collector exporter %q: %w", diagKey, confErr)
			}
			var (
				subConf   *confmap.Conf
				nullSizer collectorSQConfmapNullSizers
			)
			subConf, rawExp, nullSizer = extractSanitizedConfmapExporter(resolvedConf, "exporter", "exporters."+diagKey)
			if strVal, isResStr := rawExp.(string); isResStr && strings.Contains(strVal, "${") {
				preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(rawStr, lookupEnv)
				if preErr != nil {
					return nil, meta, fmt.Errorf("resolving collector exporter %q: %w", diagKey, sanitizeCollectorConfmapError(preErr))
				}
				if preStr, preOK := preEscapeElementAsString(preExpanded); !preOK || hasUnclosedUnescapedConfmapInterpolation(preStr) {
					return nil, meta, fmt.Errorf("resolving collector exporter %q: unclosed ${...} reference", diagKey)
				}
			}
			envSourcedConfs[k] = subConf
			envSQNullSizers[k] = nullSizer
			bodyFromEnv = true
		}
		if rawExp != nil {
			switch rawExp.(type) {
			case map[string]any, map[any]any:
			default:
				return nil, meta, fmt.Errorf("collector exporter %q must be a YAML map or null, got %s", diagKey, describeYAMLValueKind(rawExp))
			}
		}
		envSourcedExporters[k] = bodyFromEnv
		expandedExporters[k] = rawExp
	}
	for _, k := range exporterKeys {
		expID, _ := parseComponentID(k)
		canonical := expID.String()
		// Collector decodes exporters into map[component.ID]map[string]any and looks up
		// each entry via conf.Sub(id.String()), so any key under exporters: differing
		// from id.String() yields an empty component config. Canonical unused keys (such
		// as "custom/a": {}) pass and are pruned below; non-canonical unfamiliar types
		// (such as "custom /a": {}) fail closed, while empty-default types ("debug /a",
		// "nop /a") are permitted and pruned.
		if k != canonical && exporterRequiresNonEmptyConfig(expID) {
			return nil, meta, fmt.Errorf("collector exporter %q must use canonical component ID %q", exporterDiagLabel(k), exporterDiagLabel(canonical))
		}
		// Validate canonical bundled stock exporters (debug, file) before pruning so
		// invalid or env-expanded configurations fail preflight identically to otelcol-bq.
		if k == canonical && !sameComponentID(k, meta.activeExporterID) {
			if vErr := validateBundledInactiveExporterConfig(expID, exporterDiagLabel(k), expandedExporters[k], envSourcedExporters[k], envSourcedConfs[k], envSQNullSizers[k], lookupEnv); vErr != nil {
				return nil, meta, vErr
			}
		}
	}
	if _, exists := exportersMap[meta.activeExporterID]; !exists {
		defined := make([]string, 0, len(exportersMap))
		for k := range exportersMap {
			defined = append(defined, k)
		}
		slices.Sort(defined)
		if hasInterpolatedExporter {
			return nil, meta, fmt.Errorf("collector pipeline %q references undefined exporter %s (defined exporters: %v)", meta.activePipelineKey, interpolatedExporterPlaceholder, defined)
		}
		return nil, meta, fmt.Errorf("collector pipeline %q references undefined exporter %q (defined exporters: %v)", meta.activePipelineKey, meta.activeExporterID, defined)
	}
	if hasListInterpolatedExporter || rawExporterID != meta.activeExporterID {
		activePipe["exporters"] = []string{meta.activeExporterID}
	}
	if envSourcedExporters[meta.activeExporterID] {
		meta.activeExporterBodyEnvSourced = true
		meta.sqConfmapNullSizers = envSQNullSizers[meta.activeExporterID]
		activeExpRaw := expandedExporters[meta.activeExporterID]
		var expandedMap map[string]any
		if activeExpRaw == nil {
			expandedMap = map[string]any{}
		} else {
			normAny, normErr := normalizeNestedMapsToStringKeys(activeExpRaw)
			if normErr != nil {
				return nil, meta, normErr
			}
			var isMap bool
			expandedMap, isMap = normAny.(map[string]any)
			if !isMap || expandedMap == nil {
				return nil, meta, fmt.Errorf("collector exporter %q must be a YAML map or null", diagExporterID)
			}
		}
		if err := rejectExporterBodyDelimiterKeysWithOptions(expandedMap, diagExporterID, "exporters."+diagExporterID, []string{"exporters", diagExporterID}, true); err != nil {
			return nil, meta, err
		}
		exportersMap[meta.activeExporterID] = escapeConfmapDollarsInYAMLValue(expandedMap)
	}
	bq, err := ensureInlineYAMLSubmap(exportersMap, meta.activeExporterID, "exporters."+diagExporterID)
	if err != nil {
		return nil, meta, err
	}
	if err := rewriteBigQueryExporterMapWithLookup(bq, diagExporterID, signal, cfg, ep, &meta, lookupEnv); err != nil {
		return nil, meta, err
	}
	meta.effectiveLogsSynthesizeInsertID = true
	if defaultCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config); ok {
		meta.effectiveLogsSynthesizeInsertID = defaultCfg.Logs.SynthesizeInsertID
		if rawLogs, hasLogs := bq["logs"]; hasLogs && rawLogs != nil {
			logsMap, isMap := rawLogs.(map[string]any)
			if !isMap {
				return nil, meta, fmt.Errorf("collector exporter %q logs must be an inline YAML map, got %T", diagExporterID, rawLogs)
			}
			resolvedLogsAny, resLogsErr := resolveCollectorEnvYAMLValueWithOptions(logsMap, "exporters."+diagExporterID+".logs", lookupEnv, true)
			if resLogsErr != nil {
				return nil, meta, resLogsErr
			}
			resolvedLogsRaw, normErr := normalizeNestedMapsToStringKeys(resolvedLogsAny)
			if normErr != nil {
				return nil, meta, normErr
			}
			if resolvedLogsMap, ok := resolvedLogsRaw.(map[string]any); ok && resolvedLogsMap != nil {
				if err := confmap.NewFromStringMap(resolvedLogsMap).Unmarshal(&defaultCfg.Logs); err != nil {
					return nil, meta, fmt.Errorf("decoding collector exporter %q logs config: %w", diagExporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"logs"}, logsMap, resolvedLogsMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
				}
				meta.effectiveLogsLogNameAttr = defaultCfg.Logs.LogNameAttribute
				meta.effectiveLogsInsertIDAttr = defaultCfg.Logs.InsertIDAttribute
				meta.effectiveLogsSynthesizeInsertID = defaultCfg.Logs.SynthesizeInsertID
			}
		}
	}
	impact := collectorPipelineIdentityEffectWithLookup(
		signal, procIDs, procMap, meta.effectiveLogsLogNameAttr, meta.effectiveLogsInsertIDAttr, lookupEnv,
	)
	meta.pipelineAltersIdentityKeys = impact.altersIdentityKeys
	meta.pipelineModifiesNonIdentityAttrs = impact.modifiesNonIdentityAttrs
	meta.canSimulateNonIdentityAttrs = impact.canSimulate
	meta.nonIdentityAttrOps = impact.ops

	for k := range exportersMap {
		if k != meta.activeExporterID {
			delete(exportersMap, k)
		}
	}

	activeExts, err := extractYAMLStringSlice(svc["extensions"])
	if err != nil {
		return nil, meta, fmt.Errorf("reading collector service.extensions: %w", err)
	}
	activeExtSet := make(map[string]struct{}, len(activeExts))
	dedupExts := make([]string, 0, len(activeExts))
	for _, extID := range activeExts {
		if _, seen := activeExtSet[extID]; !seen {
			activeExtSet[extID] = struct{}{}
			dedupExts = append(dedupExts, extID)
		}
	}

	sqMap, err := optionalInlineYAMLSubmap(bq, "sending_queue", "exporters."+diagExporterID+".sending_queue")
	if err != nil {
		return nil, meta, err
	}
	if sqMap != nil {
		if _, err := optionalInlineYAMLSubmap(sqMap, "batch", "exporters."+diagExporterID+".sending_queue.batch"); err != nil {
			return nil, meta, err
		}
		sqNilPaths := make(map[string]struct{})
		resolvedSQAny, resSQErr := resolveCollectorEnvYAMLValueTracked(sqMap, "exporters."+diagExporterID+".sending_queue", lookupEnv, true, sqNilPaths)
		if resSQErr != nil {
			return nil, meta, resSQErr
		}
		meta.sqConfmapNullSizers = meta.sqConfmapNullSizers.merge(extractSQNullSizers(sqNilPaths, "exporters."+diagExporterID+"."))
		resolvedSQNormalized, normErr := normalizeNestedMapsToStringKeys(resolvedSQAny)
		if normErr != nil {
			return nil, meta, normErr
		}
		storageInterpolated, stErr := normalizeSendingQueueStorageWithConfmap(sqMap, resolvedSQNormalized, diagExporterID, meta.activeExporterBodyEnvSourced, lookupEnv)
		if stErr != nil {
			return nil, meta, stErr
		}
		hasInterpolatedStorage := meta.activeExporterBodyEnvSourced || storageInterpolated
		sqExpCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
		if !ok {
			return nil, meta, errors.New("unexpected exporter config type")
		}
		if err := confmap.NewFromStringMap(map[string]any{"sending_queue": resolvedSQNormalized}).Unmarshal(sqExpCfg); err != nil {
			return nil, meta, fmt.Errorf("decoding collector exporter %q sending_queue config: %w", diagExporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"sending_queue"}, sqMap, resolvedSQNormalized, err, meta.activeExporterBodyEnvSourced, lookupEnv))
		}
		applyConfmapNullSizersToQueue(&sqExpCfg.QueueSettings, resolvedSQNormalized, meta.sqConfmapNullSizers)
		if q := sqExpCfg.QueueSettings.Get(); q != nil && q.StorageID != nil {
			stID := strings.TrimSpace(q.StorageID.String())
			if !isFileStorageComponentID(stID) {
				if hasInterpolatedStorage {
					return nil, meta, fmt.Errorf("collector exporter %q sending_queue.storage is unsupported; only file_storage* extensions are supported", diagExporterID)
				}
				return nil, meta, fmt.Errorf("collector exporter %q sending_queue.storage %q is unsupported; only file_storage* extensions are supported", diagExporterID, stID)
			}
			if _, isActive := activeExtSet[stID]; !isActive {
				if hasInterpolatedStorage {
					return nil, meta, fmt.Errorf("collector exporter %q sending_queue.storage is not enabled in service.extensions", diagExporterID)
				}
				return nil, meta, fmt.Errorf("collector exporter %q sending_queue.storage %q is not enabled in service.extensions", diagExporterID, stID)
			}
		}
		if sqExpCfg.QueueSettings.HasValue() {
			q := sqExpCfg.QueueSettings.Get()
			if q != nil && q.Batch.HasValue() {
				qb := q.Batch.Get()
				if qb != nil && qb.MinSize > 0 && qb.FlushTimeout > 0 {
					meta.queueBatchFlushTimeout = qb.FlushTimeout
					effectiveSizer := qb.Sizer
					if strings.TrimSpace(effectiveSizer.String()) == "" {
						effectiveSizer = q.Sizer
					}
					if s := strings.ToLower(strings.TrimSpace(effectiveSizer.String())); s == "" || s == "items" {
						meta.queueBatchMinItems = int(min(qb.MinSize, int64(math.MaxInt)))
					} else {
						meta.queueBatchMinItems = 0
					}
				}
			}
		}
	}

	extMap, extErr := optionalInlineYAMLSubmap(doc, "extensions", "extensions")
	if extErr != nil {
		return nil, meta, extErr
	}
	if len(dedupExts) > 0 {
		if extMap == nil {
			return nil, meta, fmt.Errorf("collector service.extensions references undefined extension %q (extensions section is missing)", dedupExts[0])
		}
		healthCheckCount := 0
		usedStorageDirs := make(map[string]string)
		for _, extID := range dedupExts {
			if _, exists := extMap[extID]; !exists {
				defined := make([]string, 0, len(extMap))
				for k := range extMap {
					defined = append(defined, k)
				}
				slices.Sort(defined)
				return nil, meta, fmt.Errorf("collector service.extensions references undefined extension %q (defined extensions: %v)", extID, defined)
			}
			switch {
			case isHealthCheckComponentID(extID):
				healthCheckCount++
				if healthCheckCount > 1 {
					return nil, meta, fmt.Errorf("collector service.extensions enables multiple health_check extensions (%v); at most one is supported", dedupExts)
				}
				hc, hcErr := ensureInlineYAMLSubmap(extMap, extID, "extensions."+extID)
				if hcErr != nil {
					return nil, meta, hcErr
				}
				if err := rejectCollectorHealthCheckTLS(hc, extID, lookupEnv); err != nil {
					return nil, meta, err
				}
				hc["endpoint"] = ep.healthAddr
				var rawPath string
				if rawVal, hasPath := hc["path"]; hasPath && rawVal != nil {
					pStr, ok := rawVal.(string)
					if !ok {
						return nil, meta, fmt.Errorf("collector config extensions.%s.path must be a string, got %T", extID, rawVal)
					}
					if strings.Contains(pStr, "$") {
						resolvedPath, rErr := resolveCollectorEnvStringWithOptions(pStr, lookupEnv, hasUnescapedConfmapInterpolation(pStr))
						if rErr != nil {
							return nil, meta, fmt.Errorf("resolving collector config extensions.%s.path: %w", extID, rErr)
						}
						pStr = resolvedPath
					}
					rawPath = pStr
				}
				meta.hasHealthCheck = true
				meta.healthCheckPath = normalizeHealthCheckPath(rawPath)
			case isFileStorageComponentID(extID):
				if strings.TrimSpace(ep.storageRoot) == "" {
					return nil, meta, fmt.Errorf("collector extension %q requires an isolated storageRoot directory", extID)
				}
				safeExtName := sanitizeExtensionDirName(extID)
				storageKey := strings.ToLower(safeExtName)
				if prevExt, collided := usedStorageDirs[storageKey]; collided {
					return nil, meta, fmt.Errorf("collector file_storage extensions %q and %q map to the same storage directory %q", prevExt, extID, safeExtName)
				}
				usedStorageDirs[storageKey] = extID
				queueDir := filepath.Join(ep.storageRoot, safeExtName, "queue")
				compactionDir := filepath.Join(ep.storageRoot, safeExtName, "compaction")
				if !ep.dryRun {
					if mkErr := os.MkdirAll(queueDir, 0o700); mkErr != nil {
						return nil, meta, fmt.Errorf("creating isolated file_storage queue directory for %q: %w", extID, mkErr)
					}
					if mkErr := os.MkdirAll(compactionDir, 0o700); mkErr != nil {
						return nil, meta, fmt.Errorf("creating isolated file_storage compaction directory for %q: %w", extID, mkErr)
					}
				}
				fsCfg, fsErr := ensureInlineYAMLSubmap(extMap, extID, "extensions."+extID)
				if fsErr != nil {
					return nil, meta, fsErr
				}
				fsCfg["directory"] = queueDir
				compactionCfg, compErr := ensureInlineYAMLSubmap(fsCfg, "compaction", "extensions."+extID+".compaction")
				if compErr != nil {
					return nil, meta, compErr
				}
				compactionCfg["directory"] = compactionDir
			default:
				return nil, meta, fmt.Errorf("collector service.extensions references unsupported active extension %q", extID)
			}
		}
		for k := range extMap {
			if _, used := activeExtSet[k]; !used {
				delete(extMap, k)
			}
		}
		if len(extMap) == 0 {
			delete(doc, "extensions")
		}
	} else {
		delete(doc, "extensions")
	}

	receiverIDs, err := extractYAMLStringSlice(activePipe["receivers"])
	if err != nil {
		return nil, meta, fmt.Errorf("reading receivers for collector pipeline %q: %w", meta.activePipelineKey, err)
	}
	if len(receiverIDs) == 0 {
		return nil, meta, fmt.Errorf("collector pipeline %q must configure at least 1 otlp receiver", meta.activePipelineKey)
	}
	activeReceivers := make(map[string]struct{}, len(receiverIDs))
	dedupReceivers := make([]string, 0, len(receiverIDs))
	for _, recvID := range receiverIDs {
		if !isOTLPComponentID(recvID) {
			return nil, meta, fmt.Errorf("collector pipeline %q references unsupported non-otlp receiver %q", meta.activePipelineKey, recvID)
		}
		if _, seen := activeReceivers[recvID]; !seen {
			activeReceivers[recvID] = struct{}{}
			dedupReceivers = append(dedupReceivers, recvID)
		}
	}

	receiversMap, err := optionalInlineYAMLSubmap(doc, "receivers", "receivers")
	if err != nil {
		return nil, meta, err
	}
	if receiversMap == nil {
		return nil, meta, fmt.Errorf("collector pipeline %q references undefined receiver %q (receivers section is missing)", meta.activePipelineKey, dedupReceivers[0])
	}
	for _, recvID := range dedupReceivers {
		if _, exists := receiversMap[recvID]; !exists {
			defined := make([]string, 0, len(receiversMap))
			for k := range receiversMap {
				defined = append(defined, k)
			}
			slices.Sort(defined)
			return nil, meta, fmt.Errorf("collector pipeline %q references undefined receiver %q (defined receivers: %v)", meta.activePipelineKey, recvID, defined)
		}
	}
	usedAddrs := make(map[string]struct{}, len(dedupReceivers))
	if ep.otlpAddr != "" {
		usedAddrs[ep.otlpAddr] = struct{}{}
	}
	for i, recvID := range dedupReceivers {
		otlpRecv, rErr := ensureInlineYAMLSubmap(receiversMap, recvID, "receivers."+recvID)
		if rErr != nil {
			return nil, meta, rErr
		}
		protocols, pErr := ensureInlineYAMLSubmap(otlpRecv, "protocols", "receivers."+recvID+".protocols")
		if pErr != nil {
			return nil, meta, pErr
		}
		delete(protocols, "http")
		grpcCfg, gErr := ensureInlineYAMLSubmap(protocols, "grpc", "receivers."+recvID+".protocols.grpc")
		if gErr != nil {
			return nil, meta, gErr
		}
		if rawTLS, hasTLS := grpcCfg["tls"]; hasTLS && rawTLS != nil {
			return nil, meta, fmt.Errorf("collector receiver %q configures protocols.grpc.tls, which is not supported by loopback plaintext mode", recvID)
		}
		if i == 0 {
			grpcCfg["endpoint"] = ep.otlpAddr
			continue
		}
		addr := "127.0.0.1:0"
		if i-1 < len(ep.extraOTLPAddrs) && strings.TrimSpace(ep.extraOTLPAddrs[i-1]) != "" {
			candidate := strings.TrimSpace(ep.extraOTLPAddrs[i-1])
			if candidate != "127.0.0.1:0" {
				if _, dup := usedAddrs[candidate]; dup {
					return nil, meta, fmt.Errorf("duplicate OTLP receiver endpoint %q assigned to receiver %q", candidate, recvID)
				}
				usedAddrs[candidate] = struct{}{}
			}
			addr = candidate
		}
		grpcCfg["endpoint"] = addr
		meta.extraOTLPAddrs = append(meta.extraOTLPAddrs, addr)
	}
	for k := range receiversMap {
		if _, used := activeReceivers[k]; !used {
			delete(receiversMap, k)
		}
	}

	existingTelem, err := optionalInlineYAMLSubmap(svc, "telemetry", "service.telemetry")
	if err != nil {
		return nil, meta, err
	}
	var (
		existingMetrics map[string]any
		existingLogs    map[string]any
	)
	if existingTelem != nil {
		if existingMetrics, err = optionalInlineYAMLSubmap(existingTelem, "metrics", "service.telemetry.metrics"); err != nil {
			return nil, meta, err
		}
		if existingLogs, err = optionalInlineYAMLSubmap(existingTelem, "logs", "service.telemetry.logs"); err != nil {
			return nil, meta, err
		}
		if _, err = optionalInlineYAMLSubmap(existingTelem, "traces", "service.telemetry.traces"); err != nil {
			return nil, meta, err
		}
	}
	if ep.useBQFake {
		telem, tErr := ensureInlineYAMLSubmap(svc, "telemetry", "service.telemetry")
		if tErr != nil {
			return nil, meta, tErr
		}
		delete(telem, "traces")
		sanitizedLogs := map[string]any{
			"output_paths":       []any{"stderr"},
			"error_output_paths": []any{"stderr"},
		}
		if existingLogs != nil {
			for _, scalarKey := range []string{"level", "encoding"} {
				if rawVal, ok := existingLogs[scalarKey]; ok && rawVal != nil {
					s, ok := rawVal.(string)
					if !ok {
						return nil, meta, fmt.Errorf("collector service.telemetry.logs.%s must be a string, got %T", scalarKey, rawVal)
					}
					if _, rErr := resolveCollectorEnvStringWithOptions(s, lookupEnv, true); rErr != nil {
						return nil, meta, fmt.Errorf("resolving collector service.telemetry.logs.%s: %w", scalarKey, rErr)
					}
					sanitizedLogs[scalarKey] = s
				}
			}
		}
		telem["logs"] = sanitizedLogs
		if existingMetrics != nil {
			delete(existingMetrics, "readers")
			delete(existingMetrics, "address")
		}
	}
	if ep.metricsHost != "" && ep.metricsPort > 0 {
		telem, tErr := ensureInlineYAMLSubmap(svc, "telemetry", "service.telemetry")
		if tErr != nil {
			return nil, meta, tErr
		}
		metricsCfg, mErr := ensureInlineYAMLSubmap(telem, "metrics", "service.telemetry.metrics")
		if mErr != nil {
			return nil, meta, mErr
		}
		metricsCfg["level"] = "detailed"
		metricsCfg["readers"] = []any{
			map[string]any{
				"pull": map[string]any{
					"exporter": map[string]any{
						"prometheus": map[string]any{
							"host":                ep.metricsHost,
							"port":                ep.metricsPort,
							"without_scope_info":  true,
							"without_type_suffix": true,
							"without_units":       true,
						},
					},
				},
			},
		}
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, meta, fmt.Errorf("marshaling rewritten collector YAML: %w", err)
	}
	return out, meta, nil
}

var (
	ottlDeleteMatchingKeysStmtPattern = regexp.MustCompile(`^\s*delete_matching_keys\(\s*attributes\s*,\s*("(?:[^"\\]|\\.)*")\s*\)\s*$`)
	ottlDeleteKeyStmtPattern          = regexp.MustCompile(`^\s*delete_key\(\s*attributes\s*,\s*("(?:[^"\\]|\\.)*")\s*\)\s*$`)
	ottlSetAttrStmtPattern            = regexp.MustCompile(`^\s*set\(\s*attributes\[\s*("(?:[^"\\]|\\.)*")\s*\]\s*,\s*(.+)\)\s*$`)
)

type collectorPipelineIdentityImpact struct {
	altersIdentityKeys       bool
	modifiesNonIdentityAttrs bool
	canSimulate              bool
	ops                      []collectorAttrOp
}

func isScalarAttrLiteral(val any) bool {
	switch val.(type) {
	case string, bool, int, int64, uint64, float64:
		return true
	default:
		return false
	}
}

func parseOTTLAttrLiteral(rhs string) (any, bool) {
	s := strings.TrimSpace(rhs)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u, true
		}
		return nil, false
	}
	if s == "true" {
		return true, true
	}
	if s == "false" {
		return false, true
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, true
	}
	if !strings.ContainsAny(s, "nNiI") {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f, true
		}
	}
	return nil, false
}

func isSingleStandaloneConfmapExpr(raw string) bool {
	if !strings.HasPrefix(raw, "${") || !strings.HasSuffix(raw, "}") {
		return false
	}
	return findMatchingConfmapCloseBrace(raw, 2) == len(raw)-1
}

// resolveCollectorConfmapString resolves OTel Collector confmap string expressions
// (`$$` escaping, bare `${VAR}`, and `${env:VAR}` / `${env:VAR:-default}` including
// nested fallbacks) against lookupEnv using the same rules as preflight validation,
// failing closed (ok=false) on unsupported schemes (e.g. file:, http:, yaml:),
// empty/malformed references, unclosed `${`, or cycle/depth overflow.
func resolveCollectorConfmapString(raw string, lookupEnv func(string) (string, bool)) (string, bool) {
	resolved, err := resolveCollectorEnvStringWithOptions(raw, lookupEnv, true)
	if err != nil {
		return "", false
	}
	return resolved, true
}

func resolveCollectorConfmapActionValue(raw any, lookupEnv func(string) (string, bool)) (any, bool) {
	v, isStr := raw.(string)
	if !isStr {
		return raw, true
	}
	resolved, ok := resolveCollectorConfmapString(v, lookupEnv)
	if !ok {
		return nil, false
	}
	if !isSingleStandaloneConfmapExpr(v) {
		return resolved, true
	}
	if resolved == "" {
		// Standalone unset or empty ${env:...} unmarshals as nil YAML; fail closed.
		return nil, false
	}
	var parsed any
	if err := yaml.Unmarshal([]byte(resolved), &parsed); err != nil {
		return nil, false
	}
	if parsed == nil || !isScalarAttrLiteral(parsed) {
		return nil, false
	}
	if strParsed, okStr := parsed.(string); okStr && strParsed != resolved {
		// Fail closed if YAML unmarshaling alters string content (e.g. quoted YAML scalars),
		// since confmap preserves raw yamlBytes verbatim when rawConf is string.
		return nil, false
	}
	return parsed, true
}

// collectorPipelineIdentityEffect classifies active pipeline processors for
// identity-key mutation, non-identity attribute modification, and deterministic
// pre-exporter attribute simulation using process environment lookups.
func collectorPipelineIdentityEffect(
	signal string,
	procIDs []string,
	procMap map[string]any,
	logNameAttr, insertIDAttr string,
) collectorPipelineIdentityImpact {
	return collectorPipelineIdentityEffectWithLookup(signal, procIDs, procMap, logNameAttr, insertIDAttr, os.LookupEnv)
}

func collectorPipelineIdentityEffectWithLookup(
	signal string,
	procIDs []string,
	procMap map[string]any,
	logNameAttr, insertIDAttr string,
	lookupEnv func(string) (string, bool),
) collectorPipelineIdentityImpact {
	if len(procIDs) == 0 {
		return collectorPipelineIdentityImpact{canSimulate: true}
	}
	recordIdentityAttrs := make([]string, 0, 1+len(benchLogNameAttrs)+len(benchInsertIDAttrs)+2)
	recordIdentityAttrs = append(recordIdentityAttrs, "service.name")
	recordIdentityAttrs = append(recordIdentityAttrs, benchLogNameAttrs...)
	recordIdentityAttrs = append(recordIdentityAttrs, benchInsertIDAttrs...)
	if logNameAttr != "" {
		recordIdentityAttrs = append(recordIdentityAttrs, logNameAttr)
	}
	if insertIDAttr != "" {
		recordIdentityAttrs = append(recordIdentityAttrs, insertIDAttr)
	}

	inspectAndCompileAction := func(scope string, action map[string]any, identityAttrs []string) (ops []collectorAttrOp, simOK bool, altersID bool) {
		rawActStr, ok := action["action"].(string)
		if !ok {
			return nil, false, true
		}
		actStr, ok := resolveCollectorConfmapString(rawActStr, lookupEnv)
		if !ok {
			return nil, false, true
		}
		act := strings.ToLower(strings.TrimSpace(actStr))
		switch act {
		case "delete", "insert", "update", "upsert", "hash", "convert":
		default:
			return nil, false, true
		}
		for k := range action {
			switch k {
			case "action", "key", "pattern", "value", "from_attribute", "from_context", "converted_type":
			default:
				return nil, false, true
			}
		}
		var (
			keyStr   string
			patStr   string
			compiled *regexp.Regexp
		)
		hasTarget := false
		if rawKey, hasKey := action["key"]; hasKey && rawKey != nil {
			k, ok := rawKey.(string)
			if !ok {
				return nil, false, true
			}
			resolvedKey, ok := resolveCollectorConfmapString(k, lookupEnv)
			if !ok {
				return nil, false, true
			}
			keyStr = resolvedKey
			if keyStr != "" {
				hasTarget = true
			}
			if slices.Contains(identityAttrs, keyStr) {
				return nil, false, true
			}
		}
		if rawPat, hasPat := action["pattern"]; hasPat && rawPat != nil {
			p, ok := rawPat.(string)
			if !ok {
				return nil, false, true
			}
			resolvedPat, ok := resolveCollectorConfmapString(p, lookupEnv)
			if !ok {
				return nil, false, true
			}
			re, err := regexp.Compile(resolvedPat)
			if err != nil {
				return nil, false, true
			}
			patStr = resolvedPat
			compiled = re
			if patStr != "" {
				hasTarget = true
			}
			for _, idKey := range identityAttrs {
				if re.MatchString(idKey) {
					return nil, false, true
				}
			}
		}
		if !hasTarget {
			return nil, false, true
		}

		hasFromAttr := action["from_attribute"] != nil
		hasFromCtx := action["from_context"] != nil
		hasConvType := action["converted_type"] != nil
		val, hasVal := action["value"]

		switch act {
		case "delete":
			if hasFromAttr || hasFromCtx || hasConvType || (hasVal && val != nil) {
				return nil, false, false
			}
			if keyStr != "" {
				ops = append(ops, collectorAttrOp{scope: scope, kind: "delete_key", key: keyStr})
			}
			if compiled != nil {
				ops = append(ops, collectorAttrOp{scope: scope, kind: "delete_pattern", pattern: compiled})
			}
			return ops, true, false
		case "insert", "update", "upsert":
			if keyStr == "" || compiled != nil || hasFromAttr || hasFromCtx || hasConvType || !hasVal {
				return nil, false, false
			}
			resolvedVal, valOK := resolveCollectorConfmapActionValue(val, lookupEnv)
			if !valOK || !isScalarAttrLiteral(resolvedVal) {
				return nil, false, false
			}
			return []collectorAttrOp{{
				scope: scope,
				kind:  act + "_literal",
				key:   keyStr,
				value: resolvedVal,
			}}, true, false
		default: // hash, convert
			return nil, false, false
		}
	}

	impact := collectorPipelineIdentityImpact{canSimulate: true}
	failClosed := collectorPipelineIdentityImpact{
		altersIdentityKeys:       true,
		modifiesNonIdentityAttrs: true,
		canSimulate:              false,
	}

	for _, id := range procIDs {
		switch {
		case id == "memory_limiter" || strings.HasPrefix(id, "memory_limiter/"):
			continue
		case id == "batch" || strings.HasPrefix(id, "batch/"):
			continue
		case id == "resource" || strings.HasPrefix(id, "resource/"):
			rawProcCfg, hasProcCfg := procMap[id]
			if !hasProcCfg || rawProcCfg == nil {
				continue
			}
			cfgMap, ok := rawProcCfg.(map[string]any)
			if !ok {
				return failClosed
			}
			hasFilter := false
			for k, v := range cfgMap {
				switch k {
				case "attributes":
				case "include", "exclude":
					if v != nil {
						hasFilter = true
					}
				default:
					return failClosed
				}
			}
			if hasFilter {
				impact.canSimulate = false
			}
			rawActions, hasActions := cfgMap["attributes"]
			if hasActions && rawActions != nil {
				actions, ok := rawActions.([]any)
				if !ok {
					return failClosed
				}
				if len(actions) > 0 {
					impact.modifiesNonIdentityAttrs = true
				}
				for _, item := range actions {
					actMap, ok := item.(map[string]any)
					if !ok {
						return failClosed
					}
					actOps, simOK, altersID := inspectAndCompileAction("resource", actMap, []string{"service.name"})
					if altersID {
						return failClosed
					}
					if !simOK {
						impact.canSimulate = false
					} else if impact.canSimulate {
						impact.ops = append(impact.ops, actOps...)
					}
				}
			}
		case id == "attributes" || strings.HasPrefix(id, "attributes/"):
			rawProcCfg, hasProcCfg := procMap[id]
			if !hasProcCfg || rawProcCfg == nil {
				continue
			}
			cfgMap, ok := rawProcCfg.(map[string]any)
			if !ok {
				return failClosed
			}
			hasFilter := false
			for k, v := range cfgMap {
				switch k {
				case "actions":
				case "include", "exclude":
					if v != nil {
						hasFilter = true
					}
				default:
					return failClosed
				}
			}
			if hasFilter {
				impact.canSimulate = false
			}
			rawActions, hasActions := cfgMap["actions"]
			if hasActions && rawActions != nil {
				actions, ok := rawActions.([]any)
				if !ok {
					return failClosed
				}
				if len(actions) > 0 {
					impact.modifiesNonIdentityAttrs = true
				}
				for _, item := range actions {
					actMap, ok := item.(map[string]any)
					if !ok {
						return failClosed
					}
					actOps, simOK, altersID := inspectAndCompileAction("record", actMap, recordIdentityAttrs)
					if altersID {
						return failClosed
					}
					if !simOK {
						impact.canSimulate = false
					} else if impact.canSimulate {
						impact.ops = append(impact.ops, actOps...)
					}
				}
			}
		case id == "transform" || strings.HasPrefix(id, "transform/"):
			if signal != "logs" {
				return failClosed
			}
			rawProcCfg, hasProcCfg := procMap[id]
			if !hasProcCfg || rawProcCfg == nil {
				continue
			}
			cfgMap, ok := rawProcCfg.(map[string]any)
			if !ok {
				return failClosed
			}
			for k := range cfgMap {
				if k != "error_mode" && k != "log_statements" {
					return failClosed
				}
			}
			rawGroups, hasGroups := cfgMap["log_statements"]
			if hasGroups && rawGroups != nil {
				groups, ok := rawGroups.([]any)
				if !ok {
					return failClosed
				}
				for _, g := range groups {
					gMap, ok := g.(map[string]any)
					if !ok {
						return failClosed
					}
					rawCtxStr, ok := gMap["context"].(string)
					if !ok {
						return failClosed
					}
					ctxStr, ok := resolveCollectorConfmapString(rawCtxStr, lookupEnv)
					if !ok {
						return failClosed
					}
					var (
						opScope       string
						scopeIdentity []string
					)
					switch strings.TrimSpace(ctxStr) {
					case "resource":
						opScope = "resource"
						scopeIdentity = []string{"service.name"}
					case "log":
						opScope = "record"
						scopeIdentity = recordIdentityAttrs
					default:
						return failClosed
					}
					for gk := range gMap {
						if gk != "context" && gk != "statements" && gk != "conditions" && gk != "error_mode" {
							return failClosed
						}
					}
					if rawConds, hasConds := gMap["conditions"]; hasConds && rawConds != nil {
						if condSlice, ok := rawConds.([]any); !ok || len(condSlice) > 0 {
							return failClosed
						}
					}
					var rawStmts []any
					if rawStmtsVal, hasStmts := gMap["statements"]; hasStmts && rawStmtsVal != nil {
						var stmtsOK bool
						rawStmts, stmtsOK = rawStmtsVal.([]any)
						if !stmtsOK {
							return failClosed
						}
					}
					if len(rawStmts) > 0 {
						impact.modifiesNonIdentityAttrs = true
					}
					for _, s := range rawStmts {
						rawStmtStr, ok := s.(string)
						if !ok {
							return failClosed
						}
						stmtStr, ok := resolveCollectorConfmapString(rawStmtStr, lookupEnv)
						if !ok {
							return failClosed
						}
						switch {
						case ottlDeleteMatchingKeysStmtPattern.MatchString(stmtStr):
							m := ottlDeleteMatchingKeysStmtPattern.FindStringSubmatch(stmtStr)
							pat, err := strconv.Unquote(m[1])
							if err != nil {
								return failClosed
							}
							re, err := regexp.Compile(pat)
							if err != nil {
								return failClosed
							}
							for _, idKey := range scopeIdentity {
								if re.MatchString(idKey) {
									return failClosed
								}
							}
							if impact.canSimulate {
								impact.ops = append(impact.ops, collectorAttrOp{
									scope:   opScope,
									kind:    "delete_pattern",
									pattern: re,
								})
							}
						case ottlDeleteKeyStmtPattern.MatchString(stmtStr):
							m := ottlDeleteKeyStmtPattern.FindStringSubmatch(stmtStr)
							key, err := strconv.Unquote(m[1])
							if err != nil || slices.Contains(scopeIdentity, key) {
								return failClosed
							}
							if impact.canSimulate {
								impact.ops = append(impact.ops, collectorAttrOp{
									scope: opScope,
									kind:  "delete_key",
									key:   key,
								})
							}
						case ottlSetAttrStmtPattern.MatchString(stmtStr):
							m := ottlSetAttrStmtPattern.FindStringSubmatch(stmtStr)
							key, err := strconv.Unquote(m[1])
							if err != nil || slices.Contains(scopeIdentity, key) {
								return failClosed
							}
							rhs := m[2]
							if strings.Contains(rhs, "set(") || strings.Contains(rhs, "delete_") || strings.Contains(rhs, "keep_") || strings.Contains(rhs, "replace_") || strings.Contains(rhs, ";") {
								return failClosed
							}
							scalar, litOK := parseOTTLAttrLiteral(rhs)
							if !litOK {
								impact.canSimulate = false
							} else if impact.canSimulate {
								impact.ops = append(impact.ops, collectorAttrOp{
									scope: opScope,
									kind:  "upsert_literal",
									key:   key,
									value: scalar,
								})
							}
						default:
							return failClosed
						}
					}
				}
			}
		default:
			return failClosed
		}
	}
	if !impact.canSimulate {
		impact.ops = nil
	}
	return impact
}

func validateCollectorPreflightConfig(cfg RunnerConfig, signal string) error {
	_, err := validateCollectorPreflightConfigWithMeta(cfg, signal)
	return err
}

func validateCollectorPreflightConfigWithMeta(cfg RunnerConfig, signal string) (collectorRewriteMeta, error) {
	var emptyMeta collectorRewriteMeta
	if strings.TrimSpace(cfg.CollectorBin) != "" {
		if _, err := resolveCollectorBinaryPath(cfg.CollectorBin); err != nil {
			return emptyMeta, err
		}
	}
	resolvedCfgPath := resolveCollectorConfigPath(cfg.CollectorConfig)
	rawYAML, err := os.ReadFile(resolvedCfgPath)
	if err != nil {
		return emptyMeta, fmt.Errorf("reading collector config %q: %w", cfg.CollectorConfig, err)
	}
	rewrittenYAML, meta, err := rewriteCollectorLoopbackConfig(rawYAML, cfg, signal, collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: "preflight",
		useBQFake:   !cfg.CollectorAllowLive,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
		dryRun:      true,
	})
	if err != nil {
		return emptyMeta, err
	}

	var rawDoc any
	if err := yaml.Unmarshal(rewrittenYAML, &rawDoc); err != nil {
		return emptyMeta, fmt.Errorf("parsing rewritten collector YAML config: %w", err)
	}
	if err := rejectCollidingYAMLMapKeys(rawDoc, "rewritten collector YAML config", false); err != nil {
		return emptyMeta, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(rewrittenYAML, &doc); err != nil {
		return emptyMeta, fmt.Errorf("parsing rewritten collector YAML config: %w", err)
	}
	exportersMap, ok := doc["exporters"].(map[string]any)
	if !ok {
		return emptyMeta, errors.New("rewritten collector config missing exporters map")
	}
	diagExporterID := meta.exporterDiagnosticID()
	bqMap, ok := exportersMap[meta.activeExporterID].(map[string]any)
	if !ok {
		return emptyMeta, fmt.Errorf("rewritten collector exporter %q is not a map", diagExporterID)
	}

	bqForDecode := make(map[string]any, len(bqMap))
	for k, v := range bqMap {
		// Credentials are validated and stored into meta.effectiveCredentials by
		// rewriteBigQueryExporterMapWithLookup; excluding them (and live endpoints,
		// which are already unmarshaled into meta.effectiveEndpoint) guarantees
		// secret paths, inline JSON, and admin_url userinfo/queries never appear
		// in confmap decode errors.
		if k == "credentials" || (cfg.CollectorAllowLive && k == "endpoint") {
			continue
		}
		bqForDecode[k] = v
	}

	lookupEnv := collectorEnvLookup(cfg.MaxProcs)
	bqNilPaths := make(map[string]struct{})
	resolvedBQAny, resErr := resolveCollectorEnvYAMLValueTracked(bqForDecode, "exporters."+diagExporterID, lookupEnv, true, bqNilPaths)
	if resErr != nil {
		return emptyMeta, resErr
	}
	sqNullSizers := meta.sqConfmapNullSizers.merge(extractSQNullSizers(bqNilPaths, "exporters."+diagExporterID+"."))
	resolvedBQRaw, normErr := normalizeNestedMapsToStringKeys(resolvedBQAny)
	if normErr != nil {
		return emptyMeta, normErr
	}
	resolvedBQMap, ok := resolvedBQRaw.(map[string]any)
	if !ok || resolvedBQMap == nil {
		return emptyMeta, fmt.Errorf("resolved collector exporter %q is not a map", diagExporterID)
	}
	if _, stErr := normalizeSendingQueueStorageWithConfmap(bqForDecode["sending_queue"], resolvedBQMap["sending_queue"], diagExporterID, meta.activeExporterBodyEnvSourced, lookupEnv); stErr != nil {
		return emptyMeta, stErr
	}

	expCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
	if !ok {
		return emptyMeta, errors.New("unexpected exporter config type")
	}
	if err := confmap.NewFromStringMap(resolvedBQMap).Unmarshal(expCfg); err != nil {
		return emptyMeta, fmt.Errorf("decoding collector exporter %q config: %w", diagExporterID, scrubInterpolatedErrorWithScopeAndForceLookup(nil, bqForDecode, resolvedBQMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
	}
	applyConfmapNullSizersToQueue(&expCfg.QueueSettings, resolvedBQMap["sending_queue"], sqNullSizers)
	rawWriteMap, _ := bqForDecode["write"].(map[string]any)
	if err := validateCollectorWriteLimits(expCfg.Write, inspectCollectorWriteInterpMaskWithForce(rawWriteMap, meta.activeExporterBodyEnvSourced)); err != nil {
		return emptyMeta, fmt.Errorf("validating collector exporter %q write config: %w", diagExporterID, err)
	}

	// Preserve all rewritten YAML fields (QueueSettings, merged Redaction.BlockedValuePatterns,
	// Offload, AutoCreate, Quarantine, Write, TimeoutSettings, BackOffConfig) so preflight
	// validates the exact effective config loaded by the Collector child process.
	if cfg.OffloadDir != "" && (signal == "traces" || signal == "logs") {
		expCfg.Redaction.Enabled = false
	}
	if !cfg.CollectorAllowLive {
		expCfg.Credentials = bigqueryexporter.CredentialsConfig{}
		if expCfg.TimeoutSettings.Timeout > 0 {
			expCfg.TimeoutSettings.Timeout = 10 * time.Second
		}
	} else {
		expCfg.Endpoint = meta.effectiveEndpoint
		expCfg.Credentials = meta.effectiveCredentials
		if expCfg.TimeoutSettings.Timeout > 0 {
			expCfg.TimeoutSettings.Timeout = 30 * time.Second
		}
	}
	if cfg.CallTimeout > 0 && expCfg.TimeoutSettings.Timeout > 0 {
		expCfg.TimeoutSettings.Timeout = cfg.CallTimeout
	}
	if err := confmap.Validate(expCfg); err != nil {
		return emptyMeta, fmt.Errorf("validating exporter config: %w", scrubInterpolatedErrorWithScopeAndForceLookup(nil, bqForDecode, resolvedBQMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
	}
	meta.effectiveKMSKeyName = strings.TrimSpace(expCfg.KMSKeyName)
	meta.effectiveLabels = maps.Clone(expCfg.Labels)
	provisionsDedupView := (cfg.CollectorAllowLive && cfg.EphemeralDataset) || expCfg.AutoCreate.Tables || expCfg.AutoCreate.CompanionViews
	meta.destinationTables = buildCollectorEphemeralTableSpecs(signal, diagExporterID, provisionsDedupView, expCfg)
	if cfg.EphemeralDataset && cfg.CollectorAllowLive && meta.effectiveEndpoint.WithoutAuthentication {
		meta.ephemeralTables = meta.destinationTables
	}
	return meta, nil
}

func parseCollectorDurationOrZero(raw string) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0
	}
	return d
}

func mergeCollectorLabels(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		out[k] = v
	}
	return out
}

func collectorEffectiveKMSKey(expCfg *bigqueryexporter.Config, override string) string {
	if override != "" {
		return override
	}
	return expCfg.KMSKeyName
}

func buildCollectorEphemeralTableSpecs(signal, exporterID string, provisionsDedupView bool, expCfg *bigqueryexporter.Config) []ephemeralTableSpec {
	if expCfg == nil {
		return nil
	}
	var specs []ephemeralTableSpec
	switch signal {
	case "traces":
		specs = append(specs, ephemeralTableSpec{
			signal:              "traces",
			exporterID:          exporterID,
			table:               expCfg.Traces.Table,
			provisionsDedupView: provisionsDedupView,
			destOpts: schema.DestinationOptions{
				PartitionExpirationDays: expCfg.Traces.PartitionExpirationDays,
				PartitionGranularity:    bigquery.TimePartitioningType(expCfg.Traces.PartitionGranularity),
				Clustering:              slices.Clone(expCfg.Traces.Clustering),
				RequirePartitionFilter:  expCfg.Traces.RequirePartitionFilter,
				KMSKeyName:              collectorEffectiveKMSKey(expCfg, expCfg.Traces.KMSKeyName),
				Labels:                  mergeCollectorLabels(expCfg.Labels, expCfg.Traces.Labels),
				MaxStaleness:            parseCollectorDurationOrZero(expCfg.Traces.MaxStaleness),
			},
		})
	case "metrics":
		specs = append(specs, ephemeralTableSpec{
			signal:              "metrics",
			exporterID:          exporterID,
			table:               expCfg.Metrics.Table,
			provisionsDedupView: provisionsDedupView,
			destOpts: schema.DestinationOptions{
				PartitionExpirationDays: expCfg.Metrics.PartitionExpirationDays,
				PartitionGranularity:    bigquery.TimePartitioningType(expCfg.Metrics.PartitionGranularity),
				Clustering:              slices.Clone(expCfg.Metrics.Clustering),
				RequirePartitionFilter:  expCfg.Metrics.RequirePartitionFilter,
				KMSKeyName:              collectorEffectiveKMSKey(expCfg, expCfg.Metrics.KMSKeyName),
				Labels:                  mergeCollectorLabels(expCfg.Labels, expCfg.Metrics.Labels),
				MaxStaleness:            parseCollectorDurationOrZero(expCfg.Metrics.MaxStaleness),
			},
		})
	default:
		specs = append(specs, ephemeralTableSpec{
			signal:              "logs",
			exporterID:          exporterID,
			table:               expCfg.Logs.Table,
			provisionsDedupView: provisionsDedupView,
			destOpts: schema.DestinationOptions{
				PartitionExpirationDays: expCfg.Logs.PartitionExpirationDays,
				PartitionGranularity:    bigquery.TimePartitioningType(expCfg.Logs.PartitionGranularity),
				Clustering:              slices.Clone(expCfg.Logs.Clustering),
				RequirePartitionFilter:  expCfg.Logs.RequirePartitionFilter,
				KMSKeyName:              collectorEffectiveKMSKey(expCfg, expCfg.Logs.KMSKeyName),
				Labels:                  mergeCollectorLabels(expCfg.Labels, expCfg.Logs.Labels),
				MaxStaleness:            parseCollectorDurationOrZero(expCfg.Logs.MaxStaleness),
			},
		})
	}
	if expCfg.Quarantine.Enabled && strings.TrimSpace(expCfg.Quarantine.Table) != "" {
		specs = append(specs, ephemeralTableSpec{
			signal:     "quarantine",
			exporterID: exporterID,
			table:      expCfg.Quarantine.Table,
			destOpts: schema.DestinationOptions{
				PartitionExpirationDays: expCfg.Quarantine.PartitionExpirationDays,
				RequirePartitionFilter:  expCfg.Quarantine.RequirePartitionFilter,
				KMSKeyName:              collectorEffectiveKMSKey(expCfg, expCfg.Quarantine.KMSKeyName),
				Labels:                  mergeCollectorLabels(expCfg.Labels, expCfg.Quarantine.Labels),
				MaxStaleness:            parseCollectorDurationOrZero(expCfg.Quarantine.MaxStaleness),
			},
		})
	}
	return specs
}

func resolveCollectorBinaryPath(rawBin string) (string, error) {
	bin := strings.TrimSpace(rawBin)
	if bin == "" {
		return "", errors.New("collector binary path is empty")
	}
	hasSep := strings.ContainsRune(bin, os.PathSeparator) ||
		(os.PathSeparator != '/' && strings.ContainsRune(bin, '/')) ||
		filepath.VolumeName(bin) != ""
	var candidate string
	if hasSep {
		candidate = bin
	} else {
		lookedUp, err := exec.LookPath(bin)
		if err != nil {
			if errors.Is(err, exec.ErrDot) {
				return "", fmt.Errorf("collector binary %q resolved to current working directory; specify an explicit relative path (e.g. %q): %w", rawBin, "./"+bin, err)
			}
			return "", fmt.Errorf("looking up collector binary %q in PATH: %w", rawBin, err)
		}
		candidate = lookedUp
	}
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("resolving absolute path for collector binary %q: %w", rawBin, err)
	}
	binInfo, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat collector binary %q: %w", rawBin, err)
	}
	if binInfo.IsDir() {
		return "", fmt.Errorf("collector binary %q is a directory", rawBin)
	}
	if !binInfo.Mode().IsRegular() {
		return "", fmt.Errorf("collector binary %q is not a regular file", rawBin)
	}
	if runtime.GOOS != "windows" && binInfo.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("collector binary %q is not executable", rawBin)
	}
	return abs, nil
}

func resolveCollectorConfigPath(cfgPath string) string {
	if filepath.IsAbs(cfgPath) {
		return cfgPath
	}
	if _, err := os.Stat(cfgPath); err == nil {
		return cfgPath
	}
	wd, err := os.Getwd()
	if err != nil {
		return cfgPath
	}
	dir := wd
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			candidate := filepath.Join(dir, cfgPath)
			if _, cErr := os.Stat(candidate); cErr == nil {
				return candidate
			}
			return cfgPath
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return cfgPath
		}
		dir = parent
	}
}

func readPIDCPUSeconds(pid int) (float64, bool) {
	if pid <= 0 {
		return 0, false
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	s := string(raw)
	closeParen := strings.LastIndexByte(s, ')')
	if closeParen < 0 || closeParen+1 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[closeParen+1:])
	if len(fields) <= 12 {
		return 0, false
	}
	utimeTicks, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return 0, false
	}
	stimeTicks, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return 0, false
	}
	return float64(utimeTicks+stimeTicks) / linuxUserHZ, true
}

func readPIDMemoryMB(pid int) (vmRSSMB, vmHWMMB float64, ok bool) {
	if pid <= 0 {
		return 0, 0, false
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		if pid == os.Getpid() {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			sysMB := float64(ms.Sys) / (1024.0 * 1024.0)
			return sysMB, sysMB, sysMB > 0
		}
		return 0, 0, false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			vmRSSMB = parseProcStatusKBToMB(strings.TrimPrefix(line, "VmRSS:"))
		case strings.HasPrefix(line, "VmHWM:"):
			vmHWMMB = parseProcStatusKBToMB(strings.TrimPrefix(line, "VmHWM:"))
		}
	}
	if vmHWMMB < vmRSSMB {
		vmHWMMB = vmRSSMB
	}
	if vmRSSMB <= 0 && vmHWMMB <= 0 {
		if pid == os.Getpid() {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			sysMB := float64(ms.Sys) / (1024.0 * 1024.0)
			return sysMB, sysMB, sysMB > 0
		}
		return 0, 0, false
	}
	return vmRSSMB, vmHWMMB, true
}

func parseProcStatusKBToMB(rawVal string) float64 {
	fields := strings.Fields(rawVal)
	if len(fields) == 0 {
		return 0
	}
	kb, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0
	}
	return float64(kb) / 1024.0
}

func cloneCollectorPreparedBatch(src collectorPreparedBatch) collectorPreparedBatch {
	out := collectorPreparedBatch{
		sourceBytes: src.sourceBytes,
		otlpBytes:   src.otlpBytes,
		recordCount: src.recordCount,
	}
	if src.logsReq != (plogotlp.ExportRequest{}) {
		dst := plog.NewLogs()
		src.logsReq.Logs().CopyTo(dst)
		out.logsReq = plogotlp.NewExportRequestFromLogs(dst)
	}
	if src.tracesReq != (ptraceotlp.ExportRequest{}) {
		dst := ptrace.NewTraces()
		src.tracesReq.Traces().CopyTo(dst)
		out.tracesReq = ptraceotlp.NewExportRequestFromTraces(dst)
	}
	if src.metricsReq != (pmetricotlp.ExportRequest{}) {
		dst := pmetric.NewMetrics()
		src.metricsReq.Metrics().CopyTo(dst)
		out.metricsReq = pmetricotlp.NewExportRequestFromMetrics(dst)
	}
	return out
}

func selectEarliestSliceKeepMask(tsNanos []int64, targetRows int) []bool {
	type slicePointRef struct {
		tsNano int64
		ord    int
	}
	refs := make([]slicePointRef, len(tsNanos))
	for i, ts := range tsNanos {
		refs[i] = slicePointRef{tsNano: ts, ord: i}
	}
	slices.SortFunc(refs, func(a, b slicePointRef) int {
		if c := cmp.Compare(a.tsNano, b.tsNano); c != 0 {
			return c
		}
		return cmp.Compare(a.ord, b.ord)
	})
	keep := make([]bool, len(tsNanos))
	for idx := 0; idx < len(refs) && idx < targetRows; idx++ {
		keep[refs[idx].ord] = true
	}
	return keep
}

func sliceCollectorPreparedBatch(src collectorPreparedBatch, signal string, targetRows int) (collectorPreparedBatch, error) {
	if targetRows <= 0 {
		return collectorPreparedBatch{}, fmt.Errorf("cannot slice collector %s batch to %d rows", signal, targetRows)
	}
	if int64(targetRows) >= src.recordCount {
		return cloneCollectorPreparedBatch(src), nil
	}
	out := cloneCollectorPreparedBatch(src)
	switch signal {
	case "traces":
		td := out.tracesReq.Traces()
		rss := td.ResourceSpans()
		var tsNanos []int64
		for i := 0; i < rss.Len(); i++ {
			sss := rss.At(i).ScopeSpans()
			for j := 0; j < sss.Len(); j++ {
				spans := sss.At(j).Spans()
				for k := 0; k < spans.Len(); k++ {
					tsNanos = append(tsNanos, spans.At(k).StartTimestamp().AsTime().UnixNano())
				}
			}
		}
		keep := selectEarliestSliceKeepMask(tsNanos, targetRows)
		curOrd := 0
		for i := 0; i < rss.Len(); i++ {
			sss := rss.At(i).ScopeSpans()
			for j := 0; j < sss.Len(); j++ {
				spans := sss.At(j).Spans()
				spans.RemoveIf(func(ptrace.Span) bool {
					keepThis := curOrd < len(keep) && keep[curOrd]
					curOrd++
					return !keepThis
				})
			}
			sss.RemoveIf(func(ss ptrace.ScopeSpans) bool {
				return ss.Spans().Len() == 0
			})
		}
		rss.RemoveIf(func(rs ptrace.ResourceSpans) bool {
			return rs.ScopeSpans().Len() == 0
		})
		out.sourceBytes = tracesSourceContentBytes(td)
		raw, err := out.tracesReq.MarshalProto()
		if err != nil {
			return collectorPreparedBatch{}, err
		}
		out.otlpBytes = int64(len(raw))
		out.recordCount = int64(td.SpanCount())
	case "logs":
		ld := out.logsReq.Logs()
		rls := ld.ResourceLogs()
		var tsNanos []int64
		for i := 0; i < rls.Len(); i++ {
			sls := rls.At(i).ScopeLogs()
			for j := 0; j < sls.Len(); j++ {
				lrs := sls.At(j).LogRecords()
				for k := 0; k < lrs.Len(); k++ {
					tsNanos = append(tsNanos, lrs.At(k).Timestamp().AsTime().UnixNano())
				}
			}
		}
		keep := selectEarliestSliceKeepMask(tsNanos, targetRows)
		curOrd := 0
		for i := 0; i < rls.Len(); i++ {
			sls := rls.At(i).ScopeLogs()
			for j := 0; j < sls.Len(); j++ {
				lrs := sls.At(j).LogRecords()
				lrs.RemoveIf(func(plog.LogRecord) bool {
					keepThis := curOrd < len(keep) && keep[curOrd]
					curOrd++
					return !keepThis
				})
			}
			sls.RemoveIf(func(sl plog.ScopeLogs) bool {
				return sl.LogRecords().Len() == 0
			})
		}
		rls.RemoveIf(func(rl plog.ResourceLogs) bool {
			return rl.ScopeLogs().Len() == 0
		})
		out.sourceBytes = logsSourceContentBytes(ld)
		raw, err := out.logsReq.MarshalProto()
		if err != nil {
			return collectorPreparedBatch{}, err
		}
		out.otlpBytes = int64(len(raw))
		out.recordCount = int64(ld.LogRecordCount())
	case "metrics":
		md := out.metricsReq.Metrics()
		rms := md.ResourceMetrics()
		var tsNanos []int64
		collectPoint := func(ts pcommon.Timestamp) {
			tsNanos = append(tsNanos, ts.AsTime().UnixNano())
		}
		for i := 0; i < rms.Len(); i++ {
			sms := rms.At(i).ScopeMetrics()
			for j := 0; j < sms.Len(); j++ {
				ms := sms.At(j).Metrics()
				for k := 0; k < ms.Len(); k++ {
					m := ms.At(k)
					switch m.Type() {
					case pmetric.MetricTypeHistogram:
						dps := m.Histogram().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					case pmetric.MetricTypeGauge:
						dps := m.Gauge().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					case pmetric.MetricTypeSum:
						dps := m.Sum().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					case pmetric.MetricTypeSummary:
						dps := m.Summary().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					case pmetric.MetricTypeExponentialHistogram:
						dps := m.ExponentialHistogram().DataPoints()
						for l := 0; l < dps.Len(); l++ {
							collectPoint(dps.At(l).Timestamp())
						}
					}
				}
			}
		}
		keep := selectEarliestSliceKeepMask(tsNanos, targetRows)
		curOrd := 0
		nextKept := func() bool {
			keepThis := curOrd < len(keep) && keep[curOrd]
			curOrd++
			return keepThis
		}
		for i := 0; i < rms.Len(); i++ {
			sms := rms.At(i).ScopeMetrics()
			for j := 0; j < sms.Len(); j++ {
				ms := sms.At(j).Metrics()
				ms.RemoveIf(func(m pmetric.Metric) bool {
					var remaining int
					switch m.Type() {
					case pmetric.MetricTypeHistogram:
						dps := m.Histogram().DataPoints()
						dps.RemoveIf(func(pmetric.HistogramDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					case pmetric.MetricTypeGauge:
						dps := m.Gauge().DataPoints()
						dps.RemoveIf(func(pmetric.NumberDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					case pmetric.MetricTypeSum:
						dps := m.Sum().DataPoints()
						dps.RemoveIf(func(pmetric.NumberDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					case pmetric.MetricTypeSummary:
						dps := m.Summary().DataPoints()
						dps.RemoveIf(func(pmetric.SummaryDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					case pmetric.MetricTypeExponentialHistogram:
						dps := m.ExponentialHistogram().DataPoints()
						dps.RemoveIf(func(pmetric.ExponentialHistogramDataPoint) bool {
							return !nextKept()
						})
						remaining = dps.Len()
					}
					return remaining == 0
				})
			}
			sms.RemoveIf(func(sm pmetric.ScopeMetrics) bool {
				return sm.Metrics().Len() == 0
			})
		}
		rms.RemoveIf(func(rm pmetric.ResourceMetrics) bool {
			return rm.ScopeMetrics().Len() == 0
		})
		out.sourceBytes = metricsSourceContentBytes(md)
		raw, err := out.metricsReq.MarshalProto()
		if err != nil {
			return collectorPreparedBatch{}, err
		}
		out.otlpBytes = int64(len(raw))
		out.recordCount = int64(md.DataPointCount())
	default:
		return collectorPreparedBatch{}, fmt.Errorf("unsupported signal %q", signal)
	}
	return out, nil
}

func stampCollectorPreparedBatchIdentity(signal string, b collectorPreparedBatch, baseTime time.Time, startSeq uint64, upstreamInsertID bool) {
	switch signal {
	case "logs":
		if b.logsReq != (plogotlp.ExportRequest{}) {
			stampFreshLogsIdentity(b.logsReq.Logs(), baseTime, startSeq, upstreamInsertID)
		}
	case "traces":
		if b.tracesReq != (ptraceotlp.ExportRequest{}) {
			stampFreshTracesIdentity(b.tracesReq.Traces(), baseTime, startSeq)
		}
	case "metrics":
		if b.metricsReq != (pmetricotlp.ExportRequest{}) {
			stampFreshMetricsIdentity(b.metricsReq.Metrics(), baseTime, startSeq)
		}
	}
}

func stampCollectorPreparedBatchTreeEpoch(
	signal string,
	b collectorPreparedBatch,
	baseTime time.Time,
	treeStride, treeDelta uint64,
	fallbackSeq *atomic.Uint64,
	upstreamInsertID bool,
) {
	switch signal {
	case "logs":
		if b.logsReq != (plogotlp.ExportRequest{}) {
			stampLogsTreeEpoch(b.logsReq.Logs(), baseTime, treeStride, treeDelta, fallbackSeq, upstreamInsertID)
		}
	case "traces":
		if b.tracesReq != (ptraceotlp.ExportRequest{}) {
			stampTracesTreeEpoch(b.tracesReq.Traces(), baseTime, treeStride, treeDelta, fallbackSeq)
		}
	case "metrics":
		if b.metricsReq != (pmetricotlp.ExportRequest{}) {
			stampMetricsTreeEpoch(b.metricsReq.Metrics(), baseTime, treeStride, treeDelta, fallbackSeq)
		}
	}
}

func dialCollectorOTLPClient(otlpAddr string) (*grpc.ClientConn, error) {
	return grpc.NewClient(
		otlpAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(math.MaxInt32)),
	)
}

func newCollectorBatchBuilder(cfg RunnerConfig, signal string) (func(int) (collectorPreparedBatch, error), error) {
	return newCollectorBatchBuilderWithSeed(cfg, signal, 0)
}

func newCollectorBatchBuilderWithSeed(cfg RunnerConfig, signal string, seed uint64) (func(int) (collectorPreparedBatch, error), error) {
	gen := NewGenerator(GeneratorConfig{
		Seed:             seed,
		BaseTime:         benchmarkGeneratorBaseTime(cfg),
		WorkloadProfile:  cfg.WorkloadProfile,
		PayloadBytes:     cfg.PayloadBytes,
		UniquePayloads:   cfg.UniquePayloads,
		PlantSecrets:     cfg.Redaction || cfg.PlantSecrets,
		ResourceAttrs:    cfg.ResourceAttrs,
		UpstreamInsertID: cfg.UpstreamInsertID,
	})
	switch signal {
	case "logs":
		return func(n int) (collectorPreparedBatch, error) {
			ld := gen.LogsBatch(n)
			if cfg.UpstreamInsertID && cfg.WorkloadProfile != WorkloadProfileAccessLogs {
				populateLogsUpstreamInsertIDPlaceholder(ld)
			}
			srcBytes := logsSourceContentBytes(ld)
			req := plogotlp.NewExportRequestFromLogs(ld)
			raw, err := req.MarshalProto()
			if err != nil {
				return collectorPreparedBatch{}, err
			}
			return collectorPreparedBatch{
				logsReq:     req,
				sourceBytes: srcBytes,
				otlpBytes:   int64(len(raw)),
				recordCount: int64(ld.LogRecordCount()),
			}, nil
		}, nil
	case "traces":
		return func(n int) (collectorPreparedBatch, error) {
			td := gen.TracesBatch(n)
			srcBytes := tracesSourceContentBytes(td)
			req := ptraceotlp.NewExportRequestFromTraces(td)
			raw, err := req.MarshalProto()
			if err != nil {
				return collectorPreparedBatch{}, err
			}
			return collectorPreparedBatch{
				tracesReq:   req,
				sourceBytes: srcBytes,
				otlpBytes:   int64(len(raw)),
				recordCount: int64(td.SpanCount()),
			}, nil
		}, nil
	case "metrics":
		return func(n int) (collectorPreparedBatch, error) {
			md := gen.MetricsBatch(n)
			srcBytes := metricsSourceContentBytes(md)
			req := pmetricotlp.NewExportRequestFromMetrics(md)
			raw, err := req.MarshalProto()
			if err != nil {
				return collectorPreparedBatch{}, err
			}
			return collectorPreparedBatch{
				metricsReq:  req,
				sourceBytes: srcBytes,
				otlpBytes:   int64(len(raw)),
				recordCount: int64(md.DataPointCount()),
			}, nil
		}, nil
	default:
		return nil, fmt.Errorf("unsupported signal %q", signal)
	}
}

func buildCollectorEnv(maxProcs int) []string {
	base := os.Environ()
	if maxProcs <= 0 {
		return base
	}
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if runtime.GOOS == "windows" {
			if strings.EqualFold(k, "GOMAXPROCS") {
				continue
			}
		} else if k == "GOMAXPROCS" {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, fmt.Sprintf("GOMAXPROCS=%d", maxProcs))
	return out
}

func probeHTTPOK(ctx context.Context, httpClient *http.Client, url string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return false
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func normalizeHealthCheckPath(healthPath string) string {
	p := strings.TrimSpace(healthPath)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func stopCollectorProcess(p *os.Process) (killed bool) {
	if p == nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return p.Kill() == nil
	}
	err := p.Signal(syscall.SIGTERM)
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
		return false
	}
	return p.Kill() == nil
}

func finalizeCollectorShutdown(
	proc *os.Process,
	doneCh <-chan struct{},
	cmdWaitErr *error,
	ctxErr error,
	diag *boundedDiagBuffer,
) (childDone bool, err error) {
	var killedByShutdown bool
	select {
	case <-doneCh:
		childDone = true
	default:
	}
	if !childDone {
		killedByShutdown = stopCollectorProcess(proc)
		shutdownTimer := time.NewTimer(collectorShutdownTimeout)
		defer shutdownTimer.Stop()
		select {
		case <-doneCh:
			childDone = true
		case <-shutdownTimer.C:
			if proc != nil {
				_ = proc.Kill()
			}
			<-doneCh
			var diagText string
			if diag != nil {
				diagText = diag.String()
			}
			return true, fmt.Errorf("collector did not exit within %s after SIGTERM: %s", collectorShutdownTimeout, diagText)
		}
	}

	var waitErr error
	if cmdWaitErr != nil {
		waitErr = *cmdWaitErr
	}
	if waitErr != nil && ctxErr == nil && !killedByShutdown {
		var diagText string
		if diag != nil {
			diagText = diag.String()
		}
		return true, fmt.Errorf("collector exited with error (%w): %s", waitErr, diagText)
	}
	return true, nil
}

func probeCollectorReady(ctx context.Context, httpClient *http.Client, healthAddr, healthPath, metricsAddr, otlpAddr string, hasHealthCheck bool) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	if hasHealthCheck {
		hcPath := normalizeHealthCheckPath(healthPath)
		if !probeHTTPOK(probeCtx, httpClient, "http://"+healthAddr+hcPath) {
			return false
		}
	}
	if metricsAddr != "" {
		if !probeHTTPOK(probeCtx, httpClient, "http://"+metricsAddr+"/metrics") {
			return false
		}
	}

	dialer := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := dialer.DialContext(probeCtx, "tcp", otlpAddr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func waitCollectorReady(ctx context.Context, doneCh <-chan struct{}, waitErr *error, diag *boundedDiagBuffer, healthAddr, healthPath, metricsAddr, otlpAddr string, hasHealthCheck bool) error {
	httpClient := &http.Client{Timeout: 500 * time.Millisecond}
	defer httpClient.CloseIdleConnections()

	deadline := time.Now().Add(collectorStartupTimeout)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		if probeCollectorReady(ctx, httpClient, healthAddr, healthPath, metricsAddr, otlpAddr, hasHealthCheck) {
			return nil
		}
		select {
		case <-doneCh:
			var wErr error
			if waitErr != nil {
				wErr = *waitErr
			}
			return formatCollectorExitErr("collector exited before becoming ready", wErr, diag)
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if time.Now().After(deadline) {
				var diagText string
				if diag != nil {
					diagText = diag.String()
				}
				return fmt.Errorf("timed out after %s waiting for collector readiness on %s: %s", collectorStartupTimeout, otlpAddr, diagText)
			}
		}
	}
}

func parsePromLabels(raw string) map[string]string {
	labels := make(map[string]string)
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ',' || raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		eq := strings.IndexByte(raw[i:], '=')
		if eq < 0 {
			break
		}
		key := strings.TrimSpace(raw[i : i+eq])
		i += eq + 1
		if i >= n || raw[i] != '"' {
			break
		}
		i++
		var val strings.Builder
		for i < n {
			ch := raw[i]
			i++
			if ch == '\\' && i < n {
				esc := raw[i]
				i++
				switch esc {
				case 'n':
					val.WriteByte('\n')
				case 't':
					val.WriteByte('\t')
				default:
					val.WriteByte(esc)
				}
				continue
			}
			if ch == '"' {
				break
			}
			val.WriteByte(ch)
		}
		if key != "" {
			labels[key] = val.String()
		}
	}
	return labels
}

func parsePromExpositionLine(line string) (string, map[string]string, float64, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil, 0, false
	}
	var name string
	var labels map[string]string
	var rest string
	if openIdx := strings.IndexByte(line, '{'); openIdx >= 0 {
		name = strings.TrimSpace(line[:openIdx])
		closeIdx := -1
		inQuotes := false
		for i := openIdx + 1; i < len(line); i++ {
			ch := line[i]
			if ch == '\\' && inQuotes {
				i++
				continue
			}
			if ch == '"' {
				inQuotes = !inQuotes
				continue
			}
			if ch == '}' && !inQuotes {
				closeIdx = i
				break
			}
		}
		if closeIdx < 0 {
			return "", nil, 0, false
		}
		labels = parsePromLabels(line[openIdx+1 : closeIdx])
		rest = strings.TrimSpace(line[closeIdx+1:])
	} else {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return "", nil, 0, false
		}
		name = fields[0]
		rest = fields[1]
	}
	valFields := strings.Fields(rest)
	if len(valFields) == 0 || name == "" {
		return "", nil, 0, false
	}
	val, err := strconv.ParseFloat(valFields[0], 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return "", nil, 0, false
	}
	return name, labels, val, true
}

func exporterMetricSignalLabel(signal string) string {
	if signal == "traces" {
		return schema.SignalSpans
	}
	return signal
}

func exporterHelperSignalSuffix(signal string) string {
	switch signal {
	case "traces":
		return "spans"
	case "logs":
		return "log_records"
	case "metrics":
		return "metric_points"
	default:
		return ""
	}
}

func matchesSignalLabel(labels map[string]string, signal string) bool {
	if len(labels) == 0 {
		return true
	}
	sig := labels["signal"]
	return sig == "" || sig == exporterMetricSignalLabel(signal)
}

func matchesExporterLabel(labels map[string]string, activeExporterID string) bool {
	exp := labels["exporter"]
	return exp == "" ||
		(activeExporterID != "" && sameComponentID(exp, activeExporterID)) ||
		(activeExporterID == "" && isBigQueryComponentID(exp))
}

func parseCollectorPrometheusMetrics(body, signal, exporterID string) collectorMetricsSample {
	var s collectorMetricsSample
	helperSuffix := exporterHelperSignalSuffix(signal)
	var sentMetricName, sendFailedMetricName, enqueueFailedMetricName string
	if helperSuffix != "" {
		sentMetricName = "otelcol_exporter_sent_" + helperSuffix
		sendFailedMetricName = "otelcol_exporter_send_failed_" + helperSuffix
		enqueueFailedMetricName = "otelcol_exporter_enqueue_failed_" + helperSuffix
	}
	for line := range strings.SplitSeq(body, "\n") {
		rawName, labels, val, ok := parsePromExpositionLine(line)
		if !ok {
			continue
		}
		name := strings.TrimSuffix(rawName, "_total")
		switch name {
		case "otelcol_exporter_bigquery_acknowledged_rows":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.AcknowledgedRows += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_rejected_rows":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				n := int64(math.Round(val))
				s.Telemetry.RejectedRows += n
				switch labels["reason"] {
				case "request_permanent":
					s.RejectedRequestPermanent += n
				case "row_error":
					s.RejectedRowError += n
				case "offload_permanent":
					s.RejectedOffloadPermanent += n
				}
			}
		case "otelcol_exporter_bigquery_quarantined_rows":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.QuarantinedRows += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_retries":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.Retries += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_append_bytes":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.AppendBytesTotal += int64(math.Round(val))
				s.HasAppendBytesMetric = true
			}
		case "otelcol_exporter_bigquery_append_result_wait_count":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				if val > 0 {
					s.Telemetry.AppendWaitCount += uint64(math.Round(val))
				}
			}
		case "otelcol_exporter_bigquery_append_result_wait_sum":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.AppendWaitSumSeconds += val
			}
		case "otelcol_exporter_bigquery_redacted_values":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				n := int64(math.Round(val))
				s.Telemetry.RedactedValuesTotal += n
				mt := labels["match_type"]
				if mt != "" {
					if s.Telemetry.RedactedByMatchType == nil {
						s.Telemetry.RedactedByMatchType = make(map[string]int64)
					}
					s.Telemetry.RedactedByMatchType[mt] += n
				}
			}
		case "otelcol_exporter_bigquery_offloaded_payloads":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.OffloadedPayloads += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_offloaded_bytes":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.OffloadedBytes += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_offload_dedup_hits":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.Telemetry.OffloadDedupHits += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_backpressure_level":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				lvl := round2(val)
				if lvl > s.Telemetry.BackpressureLevel {
					s.Telemetry.BackpressureLevel = lvl
				}
			}
		case "otelcol_exporter_bigquery_effective_request_bytes":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				eff := int64(math.Round(val))
				if eff > 0 {
					s.Telemetry.EffectiveRequestBytes = eff
				}
			}
		case "otelcol_exporter_bigquery_backpressure_events":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				trig := labels["trigger"]
				if trig == "" {
					trig = "unknown"
				}
				if s.Telemetry.BackpressureEvents == nil {
					s.Telemetry.BackpressureEvents = make(map[string]int64)
				}
				s.Telemetry.BackpressureEvents[trig] += int64(math.Round(val))
			}
		case "otelcol_exporter_queue_size":
			if matchesExporterLabel(labels, exporterID) {
				s.QueueSize += int64(math.Round(val))
			}
		case "otelcol_exporter_bigquery_inflight_requests":
			if matchesSignalLabel(labels, signal) && matchesExporterLabel(labels, exporterID) {
				s.InflightRequests += int64(math.Round(val))
			}
		case sentMetricName:
			if sentMetricName != "" && matchesExporterLabel(labels, exporterID) {
				s.Sent += int64(math.Round(val))
				s.HasSentMetric = true
			}
		case sendFailedMetricName:
			if sendFailedMetricName != "" && matchesExporterLabel(labels, exporterID) {
				s.SendFailed += int64(math.Round(val))
			}
		case enqueueFailedMetricName:
			if enqueueFailedMetricName != "" && matchesExporterLabel(labels, exporterID) {
				s.EnqueueFailed += int64(math.Round(val))
			}
		case "otelcol_process_runtime_heap_alloc_bytes":
			if val >= 0 {
				s.HeapAllocBytes = uint64(math.Round(val))
			}
		}
	}
	rawWaitSum := s.Telemetry.AppendWaitSumSeconds
	s.Telemetry.appendWaitSumSecondsRaw = rawWaitSum
	s.Telemetry.hasRawAppendWaitSum = true
	if s.Telemetry.AppendWaitCount > 0 {
		s.Telemetry.AppendWaitMeanMs = round2((rawWaitSum * 1000.0) / float64(s.Telemetry.AppendWaitCount))
	}
	s.Telemetry.AppendWaitSumSeconds = round2(rawWaitSum)
	return s
}

func diffCollectorTelemetry(before, after collectorMetricsSample) (TelemetrySnapshot, int64) {
	var waitCount uint64
	if after.Telemetry.AppendWaitCount > before.Telemetry.AppendWaitCount {
		waitCount = after.Telemetry.AppendWaitCount - before.Telemetry.AppendWaitCount
	}
	waitSumSec := max(0.0, after.Telemetry.rawAppendWaitSumSeconds()-before.Telemetry.rawAppendWaitSumSeconds())
	var waitMeanMs float64
	if waitCount > 0 {
		waitMeanMs = round2((waitSumSec * 1000.0) / float64(waitCount))
	}

	var redactedByType map[string]int64
	for k, v := range after.Telemetry.RedactedByMatchType {
		d := v - before.Telemetry.RedactedByMatchType[k]
		if d > 0 {
			if redactedByType == nil {
				redactedByType = make(map[string]int64)
			}
			redactedByType[k] = d
		}
	}

	var bpEvents map[string]int64
	for k, v := range after.Telemetry.BackpressureEvents {
		d := v - before.Telemetry.BackpressureEvents[k]
		if d > 0 {
			if bpEvents == nil {
				bpEvents = make(map[string]int64)
			}
			bpEvents[k] = d
		}
	}

	deltaSendFailed := max(int64(0), after.SendFailed-before.SendFailed)
	return TelemetrySnapshot{
		AcknowledgedRows:        max(int64(0), after.Telemetry.AcknowledgedRows-before.Telemetry.AcknowledgedRows),
		RejectedRows:            max(int64(0), after.Telemetry.RejectedRows-before.Telemetry.RejectedRows),
		QuarantinedRows:         max(int64(0), after.Telemetry.QuarantinedRows-before.Telemetry.QuarantinedRows),
		Retries:                 max(int64(0), after.Telemetry.Retries-before.Telemetry.Retries),
		AppendBytesTotal:        max(int64(0), after.Telemetry.AppendBytesTotal-before.Telemetry.AppendBytesTotal),
		AppendWaitCount:         waitCount,
		AppendWaitSumSeconds:    round2(waitSumSec),
		AppendWaitMeanMs:        waitMeanMs,
		RedactedValuesTotal:     max(int64(0), after.Telemetry.RedactedValuesTotal-before.Telemetry.RedactedValuesTotal),
		RedactedByMatchType:     redactedByType,
		OffloadedPayloads:       max(int64(0), after.Telemetry.OffloadedPayloads-before.Telemetry.OffloadedPayloads),
		OffloadedBytes:          max(int64(0), after.Telemetry.OffloadedBytes-before.Telemetry.OffloadedBytes),
		OffloadDedupHits:        max(int64(0), after.Telemetry.OffloadDedupHits-before.Telemetry.OffloadDedupHits),
		BackpressureLevel:       after.Telemetry.BackpressureLevel,
		EffectiveRequestBytes:   after.Telemetry.EffectiveRequestBytes,
		BackpressureEvents:      bpEvents,
		appendWaitSumSecondsRaw: waitSumSec,
		hasRawAppendWaitSum:     true,
	}, deltaSendFailed
}

func scrapeCollectorMetrics(ctx context.Context, httpClient *http.Client, metricsAddr, signal, exporterID string) (collectorMetricsSample, error) {
	scrapeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(scrapeCtx, http.MethodGet, "http://"+metricsAddr+"/metrics", http.NoBody)
	if err != nil {
		return collectorMetricsSample{}, fmt.Errorf("building collector metrics request: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return collectorMetricsSample{}, fmt.Errorf("scraping collector metrics from %s: %w", metricsAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return collectorMetricsSample{}, fmt.Errorf("scraping collector metrics from %s: unexpected status %d", metricsAddr, resp.StatusCode)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return collectorMetricsSample{}, fmt.Errorf("reading collector metrics body: %w", err)
	}
	return parseCollectorPrometheusMetrics(string(bodyBytes), signal, exporterID), nil
}

func drainCollectorPipeline(
	ctx context.Context,
	httpClient *http.Client,
	metricsAddr, signal, exporterID string,
	baseline collectorMetricsSample,
	expectedSubmitted int64,
	timeout time.Duration,
	doneCh <-chan struct{},
	waitErr *error,
	diag *boundedDiagBuffer,
) (collectorMetricsSample, error) {
	sample, _, err := drainCollectorPipelineWithUnique(
		ctx, httpClient, metricsAddr, signal, exporterID,
		baseline, expectedSubmitted, timeout, doneCh, waitErr, diag,
		0, nil, 0, 0,
	)
	return sample, err
}

func computeCollectorDrainAccounted(
	baseline, cur collectorMetricsSample,
	deltaTelem TelemetrySnapshot,
	deltaSendFailed int64,
	uniqueAckedBefore int64,
	uniqueAckedFn func() int64,
) int64 {
	deltaReqPerm := max(int64(0), cur.RejectedRequestPermanent-baseline.RejectedRequestPermanent)
	deltaSent := max(int64(0), cur.Sent-baseline.Sent)
	deltaEnqueueFailed := max(int64(0), cur.EnqueueFailed-baseline.EnqueueFailed)

	nonPermRejected := max(int64(0), deltaTelem.RejectedRows-deltaReqPerm)
	exporterAccounted := deltaTelem.AcknowledgedRows + nonPermRejected + deltaSendFailed + deltaEnqueueFailed
	if cur.HasSentMetric {
		helperAccounted := deltaSent + deltaSendFailed + deltaEnqueueFailed
		exporterAccounted = min(exporterAccounted, helperAccounted)
	}
	if uniqueAckedFn != nil {
		rawUnique := uniqueAckedFn()
		if rawUnique == math.MaxInt64 {
			return exporterAccounted
		}
		uniqueAccounted := max(int64(0), rawUnique-uniqueAckedBefore) + nonPermRejected + deltaSendFailed + deltaEnqueueFailed
		return min(exporterAccounted, uniqueAccounted)
	}
	return exporterAccounted
}

func drainCollectorPipelineWithUnique(
	ctx context.Context,
	httpClient *http.Client,
	metricsAddr, signal, exporterID string,
	baseline collectorMetricsSample,
	expectedSubmitted int64,
	timeout time.Duration,
	doneCh <-chan struct{},
	waitErr *error,
	diag *boundedDiagBuffer,
	uniqueAckedBefore int64,
	uniqueAckedFn func() int64,
	batchTimeout time.Duration,
	batchSendSize int,
) (collectorMetricsSample, time.Duration, error) {
	return drainCollectorPipelineWithBatchWait(
		ctx, httpClient, metricsAddr, signal, exporterID,
		baseline, expectedSubmitted, timeout, doneCh, waitErr, diag,
		uniqueAckedBefore, uniqueAckedFn,
		collectorBatchWaitConfig{
			batchProcTimeout:  batchTimeout,
			batchProcSendSize: batchSendSize,
		},
	)
}

func drainCollectorPipelineWithBatchWait(
	ctx context.Context,
	httpClient *http.Client,
	metricsAddr, signal, exporterID string,
	baseline collectorMetricsSample,
	expectedSubmitted int64,
	timeout time.Duration,
	doneCh <-chan struct{},
	waitErr *error,
	diag *boundedDiagBuffer,
	uniqueAckedBefore int64,
	uniqueAckedFn func() int64,
	waitCfg collectorBatchWaitConfig,
) (collectorMetricsSample, time.Duration, error) {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	var (
		lastSample     collectorMetricsSample
		stableTicks    int
		lastScrape     error
		hasPrevSample  bool
		prevAccounted  int64
		lastTickTime   = time.Now()
		batchProcWait  time.Duration
		queueBatchWait time.Duration
		idleBatchWait  time.Duration
	)

	computeAccounted := func(cur collectorMetricsSample, deltaTelem TelemetrySnapshot, deltaSendFailed int64) int64 {
		return computeCollectorDrainAccounted(baseline, cur, deltaTelem, deltaSendFailed, uniqueAckedBefore, uniqueAckedFn)
	}

	for {
		cur, scrapeErr := scrapeCollectorMetrics(ctx, httpClient, metricsAddr, signal, exporterID)
		now := time.Now()
		tickDelta := now.Sub(lastTickTime)
		lastTickTime = now
		if scrapeErr == nil {
			lastSample = cur
			lastScrape = nil
			deltaTelem, deltaSendFailed := diffCollectorTelemetry(baseline, cur)
			accounted := computeAccounted(cur, deltaTelem, deltaSendFailed)
			if !hasPrevSample {
				hasPrevSample = true
				prevAccounted = accounted
			} else {
				if tickDelta > 0 && cur.InflightRequests <= 0 && accounted == prevAccounted {
					pending := expectedSubmitted - accounted
					if pending > 0 {
						if waitCfg.batchProcTimeout > 0 && cur.QueueSize <= 0 &&
							(waitCfg.batchProcSendSize <= 0 || pending < int64(waitCfg.batchProcSendSize)) &&
							batchProcWait < waitCfg.batchProcTimeout {
							batchProcWait = min(waitCfg.batchProcTimeout, batchProcWait+tickDelta)
						} else if waitCfg.queueBatchFlushTimeout > 0 &&
							(waitCfg.queueBatchMinItems <= 0 || pending < int64(waitCfg.queueBatchMinItems)) &&
							queueBatchWait < waitCfg.queueBatchFlushTimeout {
							queueBatchWait = min(waitCfg.queueBatchFlushTimeout, queueBatchWait+tickDelta)
						}
					}
					idleBatchWait = min(waitCfg.batchProcTimeout+waitCfg.queueBatchFlushTimeout, batchProcWait+queueBatchWait)
				}
				prevAccounted = accounted
			}
			if accounted >= expectedSubmitted && cur.QueueSize <= 0 && cur.InflightRequests <= 0 {
				stableTicks++
				if stableTicks >= 2 || (expectedSubmitted == 0 && stableTicks >= 1) {
					return cur, idleBatchWait, nil
				}
			} else {
				stableTicks = 0
			}
		} else {
			lastScrape = scrapeErr
			stableTicks = 0
		}

		if time.Now().After(deadline) {
			deltaTelem, deltaSendFailed := diffCollectorTelemetry(baseline, lastSample)
			accounted := computeAccounted(lastSample, deltaTelem, deltaSendFailed)
			if lastScrape != nil {
				return lastSample, idleBatchWait, fmt.Errorf(
					"timed out after %s waiting for collector pipeline to drain (submitted=%d, accounted=%d, acked=%d, rejected=%d, quarantined=%d, send_failed=%d, queue_size=%d, inflight=%d, last_scrape_err=%w)",
					timeout, expectedSubmitted, accounted,
					deltaTelem.AcknowledgedRows, deltaTelem.RejectedRows, deltaTelem.QuarantinedRows,
					deltaSendFailed, lastSample.QueueSize, lastSample.InflightRequests, lastScrape,
				)
			}
			return lastSample, idleBatchWait, fmt.Errorf(
				"timed out after %s waiting for collector pipeline to drain (submitted=%d, accounted=%d, acked=%d, rejected=%d, quarantined=%d, send_failed=%d, queue_size=%d, inflight=%d)",
				timeout, expectedSubmitted, accounted,
				deltaTelem.AcknowledgedRows, deltaTelem.RejectedRows, deltaTelem.QuarantinedRows,
				deltaSendFailed, lastSample.QueueSize, lastSample.InflightRequests,
			)
		}

		select {
		case <-ctx.Done():
			return lastSample, idleBatchWait, ctx.Err()
		case <-doneCh:
			var wErr error
			if waitErr != nil {
				wErr = *waitErr
			}
			return lastSample, idleBatchWait, formatCollectorExitErr("collector exited during pipeline drain", wErr, diag)
		case <-ticker.C:
		}
	}
}

func exportCollectorBatch(
	ctx context.Context,
	signal string,
	batch collectorPreparedBatch,
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
) (rejected int64, err error) {
	switch signal {
	case "traces":
		resp, rpcErr := tracesClient.Export(ctx, batch.tracesReq)
		if rpcErr != nil {
			return 0, rpcErr
		}
		return resp.PartialSuccess().RejectedSpans(), nil
	case "logs":
		resp, rpcErr := logsClient.Export(ctx, batch.logsReq)
		if rpcErr != nil {
			return 0, rpcErr
		}
		return resp.PartialSuccess().RejectedLogRecords(), nil
	case "metrics":
		resp, rpcErr := metricsClient.Export(ctx, batch.metricsReq)
		if rpcErr != nil {
			return 0, rpcErr
		}
		return resp.PartialSuccess().RejectedDataPoints(), nil
	default:
		return 0, fmt.Errorf("unsupported signal %q", signal)
	}
}

type collectorPhaseStats struct {
	batchesAttempted      int64
	batchesSucceeded      int64
	batchesFailed         int64
	recordsAttempted      int64
	recordsSubmitted      int64
	rejectedRecords       int64
	dispatchedSourceBytes int64
	dispatchedOTLPBytes   int64
	dispatchedRecords     int64
	hasPartialReject      bool
	latencyHist           latencyHistogram
	firstErr              error
}

type collectorWorkerBatch struct {
	batch collectorPreparedBatch
}

func buildCollectorWorkerBatchesFromPrebuilt(workers int, prebuilt []collectorPreparedBatch, ownWorkerZero bool) [][]collectorWorkerBatch {
	if workers <= 0 || len(prebuilt) == 0 {
		return nil
	}
	workerBatches := make([][]collectorWorkerBatch, workers)
	// Build higher-indexed worker clones before moving ownership of prebuilt into worker 0
	// so worker 0 avoids a duplicate copy and peaks at `workers` copies total.
	for w := workers - 1; w >= 0; w-- {
		workerBatches[w] = make([]collectorWorkerBatch, len(prebuilt))
		for i := range prebuilt {
			if ownWorkerZero && w == 0 {
				workerBatches[w][i] = collectorWorkerBatch{
					batch: prebuilt[i],
				}
				prebuilt[i] = collectorPreparedBatch{}
			} else {
				workerBatches[w][i] = collectorWorkerBatch{
					batch: cloneCollectorPreparedBatch(prebuilt[i]),
				}
			}
		}
	}
	return workerBatches
}

func runCollectorWorkerPhase(
	ctx context.Context,
	cfg RunnerConfig,
	signal string,
	duration time.Duration,
	maxBatches int,
	prebuilt []collectorPreparedBatch,
	makeBatch func(int) (collectorPreparedBatch, error),
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
	childDoneCh <-chan struct{},
) collectorPhaseStats {
	return runCollectorWorkerPhaseWithSeq(
		ctx, cfg, signal, duration, maxBatches, prebuilt, makeBatch,
		tracesClient, logsClient, metricsClient, childDoneCh, new(atomic.Uint64),
	)
}

func runCollectorWorkerPhaseWithSeq(
	ctx context.Context,
	cfg RunnerConfig,
	signal string,
	duration time.Duration,
	maxBatches int,
	prebuilt []collectorPreparedBatch,
	makeBatch func(int) (collectorPreparedBatch, error),
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
	childDoneCh <-chan struct{},
	dispatchSeq *atomic.Uint64,
) collectorPhaseStats {
	seedCount := max(1, len(prebuilt))
	workerBatches := buildCollectorWorkerBatchesFromPrebuilt(cfg.Workers, prebuilt, false)
	treeStride := computePrebuiltTreeStride(seedCount, cfg.BatchSize)
	if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
		treeStride = computePrebuiltAccessLogSeqStride(seedCount, cfg.BatchSize)
	}
	return runCollectorWorkerPhasePrepared(
		ctx, cfg, signal, duration, maxBatches,
		workerBatches, treeStride, 0,
		makeBatch, tracesClient, logsClient, metricsClient, childDoneCh, dispatchSeq,
		nil, traceKeyRecordOptions{}, logKeyRecordOptions{synthesizeInsertID: true}, metricKeyRecordOptions{},
	)
}

func runCollectorWorkerPhasePrepared(
	ctx context.Context,
	cfg RunnerConfig,
	signal string,
	duration time.Duration,
	maxBatches int,
	workerBatches [][]collectorWorkerBatch,
	treeStride uint64,
	epochOffset uint64,
	makeBatch func(int) (collectorPreparedBatch, error),
	tracesClient ptraceotlp.GRPCClient,
	logsClient plogotlp.GRPCClient,
	metricsClient pmetricotlp.GRPCClient,
	childDoneCh <-chan struct{},
	dispatchSeq *atomic.Uint64,
	phaseSubmitted *bqfake.SubmittedKeySet,
	traceKeyOpts traceKeyRecordOptions,
	logKeyOpts logKeyRecordOptions,
	metricKeyOpts metricKeyRecordOptions,
) collectorPhaseStats {
	if dispatchSeq == nil {
		dispatchSeq = new(atomic.Uint64)
	}
	if treeStride == 0 {
		if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
			treeStride = computePrebuiltAccessLogSeqStride(1, cfg.BatchSize)
		} else {
			treeStride = computePrebuiltTreeStride(1, cfg.BatchSize)
		}
	}
	var (
		batchesAttempted      atomic.Int64
		batchesSucceeded      atomic.Int64
		batchesFailed         atomic.Int64
		recordsAttempted      atomic.Int64
		recordsSubmitted      atomic.Int64
		rejectedRecords       atomic.Int64
		dispatchedSourceBytes atomic.Int64
		dispatchedOTLPBytes   atomic.Int64
		dispatchedRecords     atomic.Int64
		hasPartialReject      atomic.Bool
		globalSeq             atomic.Int64
		prebuiltDispatchSeq   atomic.Uint64
		errOnce               sync.Once
		firstErr              error
	)

	callTimeout := cfg.CallTimeout
	if callTimeout <= 0 {
		callTimeout = 30 * time.Second
	}

	startPhase := time.Now()
	deadline := startPhase.Add(duration)
	phaseCtx, phaseCancel := context.WithDeadline(ctx, deadline)
	defer phaseCancel()

	var (
		pacerMu         sync.Mutex
		nextScheduled   = startPhase
		remainingBudget int64
		pacedBatchCap   = cfg.BatchSize
	)
	budgetLimited := cfg.TargetRate > 0 && maxBatches == 0
	if budgetLimited {
		totalBudget := max(int64(1), int64(math.Round(float64(cfg.TargetRate)*duration.Seconds())))
		remainingBudget = totalBudget
		pacedBatchCap = min(cfg.BatchSize, max(1, cfg.TargetRate/max(4, cfg.Workers)))
	}

	rpcParentCtx, rpcParentCancel := context.WithCancel(ctx)
	defer rpcParentCancel()

	if childDoneCh != nil {
		go func() {
			select {
			case <-childDoneCh:
				phaseCancel()
				rpcParentCancel()
			case <-phaseCtx.Done():
			}
		}()
	}

	baseTime := benchmarkGeneratorBaseTime(cfg)
	perWorkerLatencies := make([]latencyHistogram, cfg.Workers)

	var wg sync.WaitGroup
	for workerID := range cfg.Workers {
		wg.Add(1)
		go func(wID int) {
			defer wg.Done()
			var workerSubmitted *bqfake.SubmittedKeySet
			if phaseSubmitted != nil {
				workerSubmitted = bqfake.NewSubmittedKeySet()
				defer func() {
					phaseSubmitted.Merge(workerSubmitted)
				}()
			}
			var (
				hasWorkerPrebuilt bool
				myBatches         []collectorWorkerBatch
			)
			if wID < len(workerBatches) && len(workerBatches[wID]) > 0 {
				hasWorkerPrebuilt = true
				myBatches = workerBatches[wID]
			}
			localSeq := 0
			for phaseCtx.Err() == nil && time.Now().Before(deadline) {
				gSeq := int(globalSeq.Add(1))
				if maxBatches > 0 && gSeq > maxBatches {
					return
				}

				var (
					batchRows       int64
					prebuiltOrdinal uint64
				)
				if cfg.TargetRate > 0 {
					pacerMu.Lock()
					if !nextScheduled.Before(deadline) || (budgetLimited && remainingBudget <= 0) {
						pacerMu.Unlock()
						if maxBatches == 0 {
							<-phaseCtx.Done()
						}
						return
					}
					if budgetLimited {
						batchRows = min(remainingBudget, int64(pacedBatchCap))
						remainingBudget -= batchRows
					} else {
						batchRows = int64(cfg.BatchSize)
					}
					if hasWorkerPrebuilt {
						prebuiltOrdinal = prebuiltDispatchSeq.Add(1) - 1
					}
					scheduledAt := nextScheduled
					nextScheduled = nextScheduled.Add(time.Duration(float64(time.Second) * float64(batchRows) / float64(cfg.TargetRate)))
					pacerMu.Unlock()

					if waitDur := time.Until(scheduledAt); waitDur > 0 {
						timer := time.NewTimer(waitDur)
						select {
						case <-phaseCtx.Done():
							timer.Stop()
							return
						case <-timer.C:
						}
					}
					if phaseCtx.Err() != nil {
						return
					}
				} else {
					batchRows = int64(cfg.BatchSize)
					if hasWorkerPrebuilt {
						prebuiltOrdinal = prebuiltDispatchSeq.Add(1) - 1
					}
				}

				if cfg.workerHook != nil {
					cfg.workerHook(wID, localSeq)
				}

				var (
					batch collectorPreparedBatch
					err   error
				)
				if hasWorkerPrebuilt {
					d := prebuiltOrdinal
					slotIdx := int(d % uint64(len(myBatches)))
					epoch := d / uint64(len(myBatches))
					batch = myBatches[slotIdx].batch
					if int(batchRows) < cfg.BatchSize {
						batch, err = sliceCollectorPreparedBatch(batch, signal, int(batchRows))
						if err != nil {
							batchesAttempted.Add(1)
							batchesFailed.Add(1)
							errOnce.Do(func() { firstErr = err })
							localSeq++
							continue
						}
					}
					if batch.recordCount > 0 {
						treeDelta := (epochOffset + epoch) * treeStride
						stampCollectorPreparedBatchTreeEpoch(signal, batch, baseTime, treeStride, treeDelta, dispatchSeq, cfg.UpstreamInsertID)
					}
				} else {
					batch, err = makeBatch(int(batchRows))
					if err != nil {
						batchesAttempted.Add(1)
						batchesFailed.Add(1)
						errOnce.Do(func() { firstErr = err })
						localSeq++
						continue
					}
				}
				localSeq++

				batchesAttempted.Add(1)
				recordsAttempted.Add(batch.recordCount)
				dispatchedSourceBytes.Add(batch.sourceBytes)
				dispatchedOTLPBytes.Add(batch.otlpBytes)
				dispatchedRecords.Add(batch.recordCount)

				rpcCtx, cancel := context.WithTimeout(rpcParentCtx, callTimeout)
				rpcStart := time.Now()
				rejected, rpcErr := exportCollectorBatch(rpcCtx, signal, batch, tracesClient, logsClient, metricsClient)
				rpcMs := float64(time.Since(rpcStart).Microseconds()) / 1000.0
				cancel()

				if rpcErr != nil {
					if ctx.Err() != nil {
						return
					}
					batchesFailed.Add(1)
					errOnce.Do(func() { firstErr = rpcErr })
					if childDoneCh != nil {
						select {
						case <-childDoneCh:
							return
						default:
						}
					}
					continue
				}

				perWorkerLatencies[wID].Record(rpcMs)
				if rejected > 0 {
					rejectedRecords.Add(rejected)
				}
				accepted := max(int64(0), batch.recordCount-rejected)
				if accepted == 0 && batch.recordCount > 0 {
					batchesFailed.Add(1)
					errOnce.Do(func() {
						firstErr = fmt.Errorf("collector rejected all %d records in batch", batch.recordCount)
					})
					continue
				}
				if rejected > 0 && accepted > 0 {
					hasPartialReject.Store(true)
				}
				if workerSubmitted != nil && rejected == 0 && accepted > 0 {
					switch signal {
					case "traces":
						recordDispatchedTracesKeys(workerSubmitted, batch.tracesReq.Traces(), traceKeyOpts)
					case "logs":
						recordDispatchedLogsKeys(workerSubmitted, batch.logsReq.Logs(), logKeyOpts)
					case "metrics":
						recordDispatchedMetricsKeys(workerSubmitted, batch.metricsReq.Metrics(), metricKeyOpts)
					}
				}
				batchesSucceeded.Add(1)
				recordsSubmitted.Add(accepted)
			}
		}(workerID)
	}
	wg.Wait()

	var mergedLatencies latencyHistogram
	for i := range perWorkerLatencies {
		mergedLatencies.Merge(&perWorkerLatencies[i])
	}

	return collectorPhaseStats{
		batchesAttempted:      batchesAttempted.Load(),
		batchesSucceeded:      batchesSucceeded.Load(),
		batchesFailed:         batchesFailed.Load(),
		recordsAttempted:      recordsAttempted.Load(),
		recordsSubmitted:      recordsSubmitted.Load(),
		rejectedRecords:       rejectedRecords.Load(),
		dispatchedSourceBytes: dispatchedSourceBytes.Load(),
		dispatchedOTLPBytes:   dispatchedOTLPBytes.Load(),
		dispatchedRecords:     dispatchedRecords.Load(),
		hasPartialReject:      hasPartialReject.Load(),
		latencyHist:           mergedLatencies,
		firstErr:              firstErr,
	}
}

func collectorTargetTable(signal string) string {
	switch signal {
	case "traces":
		return "otel_spans"
	case "logs":
		return "otel_logs"
	case "metrics":
		return "otel_metrics"
	default:
		return "otel_logs"
	}
}

func runCollectorSingleSignal(ctx context.Context, cfg RunnerConfig, signal string) (SignalResult, error, error) {
	return runCollectorSingleSignalWithFake(ctx, cfg, signal, nil)
}

func runCollectorSingleSignalWithFake(ctx context.Context, cfg RunnerConfig, signal string, injectedFake *bqfake.Server) (SignalResult, error, error) {
	if isLiveSinkConfig(cfg) && cfg.liveRunBaseTime.IsZero() {
		cfg.liveRunBaseTime = time.Now().UTC().Truncate(time.Second)
	}
	resolvedBin, err := resolveCollectorBinaryPath(cfg.CollectorBin)
	if err != nil {
		return SignalResult{}, nil, err
	}

	resolvedCfgPath := resolveCollectorConfigPath(cfg.CollectorConfig)
	rawYAML, err := os.ReadFile(resolvedCfgPath)
	if err != nil {
		return SignalResult{}, nil, fmt.Errorf("reading collector config %q: %w", cfg.CollectorConfig, err)
	}

	useBQFake := !cfg.CollectorAllowLive
	var fakeSrv *bqfake.Server
	if useBQFake {
		if injectedFake != nil {
			fakeSrv = injectedFake
		} else {
			fakeSrv, err = bqfake.New()
			if err != nil {
				return SignalResult{}, nil, fmt.Errorf("starting bqfake for collector mode: %w", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetDiscardRows(true)
		}
		fakeSrv.SeedDataset(cfg.ProjectID, cfg.DatasetID, cfg.Location)
	}

	storageRoot, err := os.MkdirTemp("", "bq-otel-collector-storage-*")
	if err != nil {
		return SignalResult{}, nil, fmt.Errorf("creating temporary collector storage directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(storageRoot) }()

	otlpLis, otlpAddr, err := reserveLoopbackAddr(ctx)
	if err != nil {
		return SignalResult{}, nil, err
	}
	healthLis, healthAddr, err := reserveLoopbackAddr(ctx)
	if err != nil {
		_ = otlpLis.Close()
		return SignalResult{}, nil, err
	}
	metricsLis, metricsAddr, err := reserveLoopbackAddr(ctx)
	if err != nil {
		_ = otlpLis.Close()
		_ = healthLis.Close()
		return SignalResult{}, nil, err
	}

	extraCount := max(0, countActiveSignalOTLPReceivers(rawYAML, signal)-1)
	extraListeners := make([]net.Listener, 0, extraCount)
	extraOTLPAddrs := make([]string, 0, extraCount)
	closeReservedListeners := func() {
		_ = otlpLis.Close()
		_ = healthLis.Close()
		_ = metricsLis.Close()
		for _, l := range extraListeners {
			_ = l.Close()
		}
	}
	for range extraCount {
		exLis, exAddr, exErr := reserveLoopbackAddr(ctx)
		if exErr != nil {
			closeReservedListeners()
			return SignalResult{}, nil, exErr
		}
		extraListeners = append(extraListeners, exLis)
		extraOTLPAddrs = append(extraOTLPAddrs, exAddr)
	}

	metricsHost, metricsPortStr, splitErr := net.SplitHostPort(metricsAddr)
	if splitErr != nil {
		closeReservedListeners()
		return SignalResult{}, nil, fmt.Errorf("splitting metrics address %q: %w", metricsAddr, splitErr)
	}
	metricsPort, portErr := strconv.Atoi(metricsPortStr)
	if portErr != nil {
		closeReservedListeners()
		return SignalResult{}, nil, fmt.Errorf("parsing metrics port %q: %w", metricsPortStr, portErr)
	}

	override := collectorEndpointOverride{
		otlpAddr:       otlpAddr,
		extraOTLPAddrs: extraOTLPAddrs,
		healthAddr:     healthAddr,
		metricsHost:    metricsHost,
		metricsPort:    metricsPort,
		storageRoot:    storageRoot,
		useBQFake:      useBQFake,
	}
	if fakeSrv != nil {
		override.fakeGRPCURL = fakeSrv.Addr()
		override.fakeRESTURL = strings.TrimRight(fakeSrv.RESTURL(), "/") + "/bigquery/v2/"
	}

	rewrittenYAML, meta, err := rewriteCollectorLoopbackConfig(rawYAML, cfg, signal, override)
	if err != nil {
		closeReservedListeners()
		return SignalResult{}, nil, err
	}
	if fakeSrv != nil && meta.effectiveTable != collectorTargetTable(signal) {
		if seedErr := fakeSrv.SeedTable(cfg.ProjectID, cfg.DatasetID, meta.effectiveTable, signalTableSchema(signal)); seedErr != nil {
			closeReservedListeners()
			return SignalResult{}, nil, fmt.Errorf("seeding custom table %q in bqfake: %w", meta.effectiveTable, seedErr)
		}
	}

	tempCfgFile, err := os.CreateTemp("", "bq-otel-collector-*.yaml")
	if err != nil {
		closeReservedListeners()
		return SignalResult{}, nil, fmt.Errorf("creating temporary collector config: %w", err)
	}
	tempCfgPath := tempCfgFile.Name()
	defer func() { _ = os.Remove(tempCfgPath) }()
	if _, writeErr := tempCfgFile.Write(rewrittenYAML); writeErr != nil {
		_ = tempCfgFile.Close()
		closeReservedListeners()
		return SignalResult{}, nil, fmt.Errorf("writing temporary collector config: %w", writeErr)
	}
	if closeErr := tempCfgFile.Close(); closeErr != nil {
		closeReservedListeners()
		return SignalResult{}, nil, fmt.Errorf("closing temporary collector config: %w", closeErr)
	}

	usesNullIDTracker := signal == "logs" && !meta.effectiveLogsSynthesizeInsertID && !cfg.UpstreamInsertID
	usesTaggedTracker := signal == "metrics" || (signal == "logs" && meta.effectiveLogsSynthesizeInsertID && !cfg.UpstreamInsertID)
	faultSimEnabled := fakeSrv != nil && (cfg.SimulateThrottleEvery > 0 || cfg.SimulateAckDelay > 0)
	if faultSimEnabled && cfg.TargetRate > 0 {
		var limit int64
		if usesNullIDTracker {
			limit = int64(fakeSrv.MaxTrackedNullIDLogRows())
		} else {
			limit = int64(fakeSrv.MaxTrackedGeneratedRowsForSignal(signal, usesTaggedTracker))
		}
		estimatedRows := max(int64(1), int64(math.Round(float64(cfg.TargetRate)*cfg.Duration.Seconds())))
		if estimatedRows > limit {
			closeReservedListeners()
			return SignalResult{}, nil, fmt.Errorf(
				"estimated steady-state volume (%d rows at rate=%d for duration=%s) exceeds bqfake unique-acked row tracking limit (%d) on destination table %q; lower -rate or -duration so fault-simulated runs stay within %d unique rows, or omit -simulate-throttle-every / -simulate-ack-delay",
				estimatedRows, cfg.TargetRate, cfg.Duration, limit, meta.effectiveTable, limit,
			)
		}
	}
	effectiveUniquePayloads := cfg.UniquePayloads
	usePrebuilt := !effectiveUniquePayloads && !collectorUsesDynamicPacing(cfg)
	if usePrebuilt {
		if bErr := validatePrebuiltBatchBudget(cfg); bErr != nil {
			closeReservedListeners()
			return SignalResult{}, nil, bErr
		}
	}
	batchCfg := cfg
	batchCfg.UniquePayloads = effectiveUniquePayloads

	var (
		workerBatches          [][]collectorWorkerBatch
		treeStride             uint64 = 7
		makeBatch              func(int) (collectorPreparedBatch, error)
		warmupPartialMakeBatch func(int) (collectorPreparedBatch, error)
		steadyPartialMakeBatch func(int) (collectorPreparedBatch, error)
	)
	if usePrebuilt && cfg.Workers > 0 {
		geom := computeWorkerSlotGeometry(cfg, signal)
		if geom.seedBatchCount > 0 {
			seedMakeBatch, sErr := newCollectorBatchBuilder(batchCfg, signal)
			if sErr != nil {
				closeReservedListeners()
				return SignalResult{}, nil, sErr
			}
			seedBatches := make([]collectorPreparedBatch, geom.seedBatchCount)
			for i := range geom.seedBatchCount {
				sb, bErr := seedMakeBatch(cfg.BatchSize)
				if bErr != nil {
					closeReservedListeners()
					return SignalResult{}, nil, bErr
				}
				seedBatches[i] = sb
			}
			workerBatches = buildCollectorWorkerBatchesFromPrebuilt(cfg.Workers, seedBatches, true)
			seedBatches = nil
			if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
				treeStride = computePrebuiltAccessLogSeqStride(geom.seedBatchCount, cfg.BatchSize)
			} else {
				treeStride = computePrebuiltTreeStride(geom.seedBatchCount, cfg.BatchSize)
			}
		}
	}
	if len(workerBatches) == 0 {
		var makeBatchSeed uint64
		if cfg.WarmupDuration > 0 && !usePrebuilt {
			makeBatchSeed = uint64(warmupTreeBaseOffset)
		}
		makeBatch, err = newCollectorBatchBuilderWithSeed(batchCfg, signal, makeBatchSeed)
		if err != nil {
			closeReservedListeners()
			return SignalResult{}, nil, err
		}
		warmupPartialMakeBatch = makeBatch
		steadyPartialMakeBatch = makeBatch
		if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
			treeStride = computePrebuiltAccessLogSeqStride(1, cfg.BatchSize)
		} else {
			treeStride = computePrebuiltTreeStride(1, cfg.BatchSize)
		}
	}
	var warmupEpochOffset uint64
	if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
		warmupEpochOffset = max(uint64(1), (uint64(warmupAccessLogSeqOffset)+treeStride-1)/treeStride)
	} else {
		warmupEpochOffset = max(uint64(1), (uint64(warmupTreeBaseOffset)+treeStride-1)/treeStride)
	}

	closeReservedListeners()

	diag := &boundedDiagBuffer{}
	if meta.activeExporterDiagnosticID == interpolatedExporterPlaceholder && meta.activeExporterID != "" {
		diag.SetExporterIDRedaction(meta.activeExporterID)
	}
	diagSecrets := slices.Clone(meta.rawCredentialSecrets)
	if cfg.CollectorAllowLive {
		diagSecrets = append(diagSecrets, collectEndpointURLSecrets(meta.effectiveEndpoint)...)
	}
	diag.SetCredentialRedactions(meta.effectiveCredentials, diagSecrets...)
	cmd := exec.CommandContext(ctx, resolvedBin, "--config="+tempCfgPath)
	cmd.Env = buildCollectorEnv(cfg.MaxProcs)
	cmd.Stdout = diag
	cmd.Stderr = diag
	cmd.Cancel = func() error {
		stopCollectorProcess(cmd.Process)
		return nil
	}
	cmd.WaitDelay = 10 * time.Second

	if startErr := cmd.Start(); startErr != nil {
		return SignalResult{}, nil, fmt.Errorf("starting collector %q: %w", cfg.CollectorBin, startErr)
	}

	doneCh := make(chan struct{})
	var cmdWaitErr error
	go func() {
		cmdWaitErr = cmd.Wait()
		close(doneCh)
	}()

	childDone := false
	terminateCollector := func() {
		if !childDone && cmd.Process != nil {
			stopCollectorProcess(cmd.Process)
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			select {
			case <-doneCh:
			case <-timer.C:
				_ = cmd.Process.Kill()
				<-doneCh
			}
			childDone = true
		}
	}
	defer terminateCollector()

	if readyErr := waitCollectorReady(ctx, doneCh, &cmdWaitErr, diag, healthAddr, meta.healthCheckPath, metricsAddr, otlpAddr, meta.hasHealthCheck); readyErr != nil {
		return SignalResult{}, nil, readyErr
	}

	metricsClientHTTP := &http.Client{Timeout: 2 * time.Second}
	defer metricsClientHTTP.CloseIdleConnections()

	conn, err := dialCollectorOTLPClient(otlpAddr)
	if err != nil {
		return SignalResult{}, nil, fmt.Errorf("dialing collector OTLP gRPC %s: %w", otlpAddr, err)
	}
	defer func() { _ = conn.Close() }()

	tracesClient := ptraceotlp.NewGRPCClient(conn)
	logsClient := plogotlp.NewGRPCClient(conn)
	metricsClient := pmetricotlp.NewGRPCClient(conn)

	drainTimeout := max(collectorMinDrainTimeout, cfg.CallTimeout)
	totalBatchTimeout := meta.batchProcessorTimeout + meta.queueBatchFlushTimeout
	if totalBatchTimeout > 0 {
		drainTimeout = max(drainTimeout, 2*totalBatchTimeout+5*time.Second)
	}
	batchWaitCfg := collectorBatchWaitConfig{
		batchProcTimeout:       meta.batchProcessorTimeout,
		batchProcSendSize:      meta.batchProcessorSendSize,
		queueBatchFlushTimeout: meta.queueBatchFlushTimeout,
		queueBatchMinItems:     meta.queueBatchMinItems,
	}
	baseMetrics, err := scrapeCollectorMetrics(ctx, metricsClientHTTP, metricsAddr, signal, meta.activeExporterID)
	if err != nil {
		return SignalResult{}, nil, err
	}

	var dispatchSeq atomic.Uint64
	targetTableKey := bqfake.CanonicalTableKey(cfg.ProjectID, cfg.DatasetID, meta.effectiveTable)
	activeTrackingLimit := func(snap bqfake.TableStatsSnapshot, rec bqfake.ReconciliationResult) (int, string) {
		if usesNullIDTracker && !snap.UniqueSaturated && !rec.Saturated {
			if _, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable(targetTableKey); tier2Hashes == 0 {
				return fakeSrv.MaxTrackedNullIDLogRows(), bqfake.SaturationUnitRows
			}
		}
		return effectiveUniqueSaturatedLimit(fakeSrv, targetTableKey, signal, usesTaggedTracker, snap, rec)
	}
	formatWarmupUniqueAckedSaturatedErr := func(snap bqfake.TableStatsSnapshot, rec bqfake.ReconciliationResult) error {
		limit, unit := activeTrackingLimit(snap, rec)
		return fmt.Errorf(
			"bqfake warmup unique-acked row tracking saturated at %d %s on destination table %q; warmup distinct-row delivery cannot be verified (lower -rate, shorten warmup_duration, or omit -soak so warmup stays within %d %s)",
			limit, unit, meta.effectiveTable, limit, unit,
		)
	}
	formatUniqueAckedSaturatedErr := func(snap bqfake.TableStatsSnapshot, rec bqfake.ReconciliationResult) error {
		limit, unit := activeTrackingLimit(snap, rec)
		if faultSimEnabled {
			return fmt.Errorf(
				"bqfake unique-acked row tracking saturated at %d %s on destination table %q; unique_delivery_verified cannot be asserted (lower -rate or -duration so fault-simulated runs stay within %d %s, or disable -simulate-throttle-every / -simulate-ack-delay)",
				limit, unit, meta.effectiveTable, limit, unit,
			)
		}
		return fmt.Errorf(
			"bqfake unique-acked row tracking saturated at %d %s on destination table %q; unique_delivery_verified cannot be asserted (lower -rate or -duration so runs stay within %d %s)",
			limit, unit, meta.effectiveTable, limit, unit,
		)
	}

	pid := cmd.Process.Pid
	var keyRedactor *redact.Redactor
	redactorOK := true
	if meta.effectiveRedaction {
		if !meta.effectiveRedactionConfig.Enabled {
			redactorOK = false
		} else {
			keyRedactor, redactorOK = buildBenchRedactor(meta.effectiveRedactionConfig)
		}
	}
	needsDerivedTag := (signal == "logs" && meta.effectiveLogsSynthesizeInsertID && !cfg.UpstreamInsertID) || signal == "metrics"
	canPredictDerivedTag := redactorOK && (!meta.pipelineModifiesNonIdentityAttrs || meta.canSimulateNonIdentityAttrs)
	canReconcile := !meta.pipelineAltersIdentityKeys && redactorOK && (!needsDerivedTag || canPredictDerivedTag)
	var attrOps []collectorAttrOp
	if canReconcile {
		attrOps = meta.nonIdentityAttrOps
	}
	traceKeyOpts := traceKeyRecordOptions{
		redactor: keyRedactor,
		attrOps:  attrOps,
	}
	logKeyOpts := logKeyRecordOptions{
		logNameAttr:        meta.effectiveLogsLogNameAttr,
		insertIDAttr:       meta.effectiveLogsInsertIDAttr,
		synthesizeInsertID: meta.effectiveLogsSynthesizeInsertID,
		predictDerivedTag:  canPredictDerivedTag,
		redactor:           keyRedactor,
		attrOps:            attrOps,
	}
	metricKeyOpts := metricKeyRecordOptions{
		predictDerivedTag: canPredictDerivedTag,
		redactor:          keyRedactor,
		attrOps:           attrOps,
	}
	// Enable unique tracking once per signal before any warmup phase so steady-state
	// replays of warmup rows remain recognized and counted against delta tracking.
	if fakeSrv != nil {
		fakeSrv.SetTrackUniqueAcked(true)
	}
	if cfg.WarmupDuration > 0 {
		warmupRunCtx := ctx
		var (
			cancelWarmupRun       context.CancelFunc
			warmupBeforeSnap      bqfake.TableStatsSnapshot
			warmupSubmitted       *bqfake.SubmittedKeySet
			warmupSinkAckedBefore int64
			warmupSinkAckedFn     func() int64
			warmupFaultSimEnabled bool
		)
		if fakeSrv != nil {
			// Periodic faults are only activated after warmup, so only relax warmup
			// replay/commit checks when retry/delay faults were already queued for warmup.
			warmupFaultSimEnabled = faultSimEnabled && fakeSrv.PendingFaultsForTable(targetTableKey) > 0
			warmupRunCtx, cancelWarmupRun = context.WithCancel(ctx)
			fakeSrv.SetOnUniqueAckedSaturated(func(tbl string) {
				if tbl == "" || tbl == targetTableKey {
					cancelWarmupRun()
				}
			})
			fakeSrv.BeginUniqueAckedPhase(targetTableKey)
			warmupBeforeSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
			if canReconcile {
				warmupSubmitted = bqfake.NewSubmittedKeySet()
			}
			warmupSinkAckedBefore = warmupBeforeSnap.UniqueAckedRows
			warmupSinkAckedFn = func() int64 {
				snap := fakeSrv.TableStatsSnapshotForTable(targetTableKey)
				if snap.UniqueSaturated {
					return math.MaxInt64
				}
				return snap.UniqueAckedRows
			}
		}
		dispatchSeq.Store(warmupAccessLogSeqOffset)
		warmupStats := runCollectorWorkerPhasePrepared(
			warmupRunCtx, cfg, signal, cfg.WarmupDuration, 0,
			workerBatches, treeStride, warmupEpochOffset,
			warmupPartialMakeBatch, tracesClient, logsClient, metricsClient, doneCh, &dispatchSeq,
			warmupSubmitted, traceKeyOpts, logKeyOpts, metricKeyOpts,
		)
		if cancelWarmupRun != nil {
			cancelWarmupRun()
		}
		if fakeSrv != nil {
			fakeSrv.SetOnUniqueAckedSaturated(nil)
		}
		if fakeSrv != nil {
			if snap := fakeSrv.TableStatsSnapshotForTable(targetTableKey); snap.UniqueSaturated {
				_ = conn.Close()
				terminateCollector()
				satErr := formatWarmupUniqueAckedSaturatedErr(snap, bqfake.ReconciliationResult{})
				return SignalResult{}, errors.Join(warmupStats.firstErr, satErr), satErr
			}
		}
		if ctx.Err() != nil {
			return SignalResult{}, warmupStats.firstErr, ctx.Err()
		}
		if warmupStats.firstErr != nil && !cfg.AllowPartialFailures {
			return SignalResult{}, warmupStats.firstErr, warmupStats.firstErr
		}
		warmupAfter, _, drainErr := drainCollectorPipelineWithBatchWait(
			ctx, metricsClientHTTP, metricsAddr, signal, meta.activeExporterID,
			baseMetrics, warmupStats.recordsSubmitted, drainTimeout, doneCh, &cmdWaitErr, diag,
			warmupSinkAckedBefore, warmupSinkAckedFn, batchWaitCfg,
		)
		if drainErr != nil {
			if fakeSrv != nil {
				if snap := fakeSrv.TableStatsSnapshotForTable(targetTableKey); snap.UniqueSaturated {
					_ = conn.Close()
					terminateCollector()
					satErr := formatWarmupUniqueAckedSaturatedErr(snap, bqfake.ReconciliationResult{})
					return SignalResult{}, errors.Join(warmupStats.firstErr, satErr), satErr
				}
			}
			return SignalResult{}, warmupStats.firstErr, drainErr
		}
		var (
			warmupCommitted       int64
			warmupUnique          int64
			warmupReplayed        int64
			warmupUnexpected      int64
			warmupUncertainFaults int64
			warmupUncertainRows   int64
			warmupDelayedAcks     int64
			warmupReplayAllowed   bool
			warmupAfterSnap       bqfake.TableStatsSnapshot
			warmupRec             bqfake.ReconciliationResult
			warmupHasRec          bool
		)
		warmupTelem, warmupSendFailed := diffCollectorTelemetry(baseMetrics, warmupAfter)
		warmupEnqueueFailed := max(int64(0), warmupAfter.EnqueueFailed-baseMetrics.EnqueueFailed)
		if fakeSrv != nil {
			if warmupSubmitted != nil && !warmupStats.hasPartialReject {
				warmupAfterSnap, warmupRec = fakeSrv.ReconcileAndSnapshotForTable(targetTableKey, warmupSubmitted)
				warmupHasRec = true
			} else {
				warmupAfterSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
			}
			if warmupAfterSnap.UniqueSaturated || warmupRec.Saturated {
				_ = conn.Close()
				terminateCollector()
				satErr := formatWarmupUniqueAckedSaturatedErr(warmupAfterSnap, warmupRec)
				return SignalResult{}, errors.Join(warmupStats.firstErr, satErr), satErr
			}
			warmupUncertainFaults = max(int64(0), warmupAfterSnap.TriggeredUncertainCommitFaults-warmupBeforeSnap.TriggeredUncertainCommitFaults)
			warmupUncertainRows = max(int64(0), warmupAfterSnap.TriggeredUncertainCommitRows-warmupBeforeSnap.TriggeredUncertainCommitRows)
			warmupDelayedAcks = max(int64(0), warmupAfterSnap.TriggeredDelayedAckFaults-warmupBeforeSnap.TriggeredDelayedAckFaults)
			warmupReplayAllowed = warmupFaultSimEnabled && (warmupTelem.Retries > 0 || warmupUncertainFaults > 0)
			warmupCommitted = max(int64(0), warmupAfterSnap.AckedRows-warmupBeforeSnap.AckedRows)
			warmupRawUnique := max(int64(0), warmupAfterSnap.UniqueAckedRows-warmupBeforeSnap.UniqueAckedRows)
			warmupRawBytes := max(int64(0), warmupAfterSnap.UniqueAckedBytes-warmupBeforeSnap.UniqueAckedBytes)
			warmupNullRepeatRows := max(int64(0), warmupAfterSnap.NullIDRepeatRows-warmupBeforeSnap.NullIDRepeatRows)
			warmupNullRepeatBytes := max(int64(0), warmupAfterSnap.NullIDRepeatBytes-warmupBeforeSnap.NullIDRepeatBytes)
			warmupUnique, _, warmupReplayed, warmupUnexpected = computeFakePhaseDeliveryStats(
				warmupCommitted, warmupRawUnique, warmupRawBytes,
				warmupNullRepeatRows, warmupNullRepeatBytes,
				warmupRec, warmupHasRec, warmupReplayAllowed,
			)
		}
		warmupAckBad := warmupTelem.AcknowledgedRows != warmupStats.recordsSubmitted
		if warmupReplayAllowed && fakeSrv != nil {
			warmupAckBad = warmupTelem.AcknowledgedRows < warmupStats.recordsSubmitted || warmupTelem.AcknowledgedRows > warmupCommitted
		}
		maxWarmupReplays := warmupUncertainRows
		if warmupDelayedAcks > 0 && warmupTelem.Retries > 0 && cfg.BatchSize > 0 {
			maxWarmupReplays += warmupTelem.Retries * int64(cfg.BatchSize)
		}
		warmupReplayExceedsObserved := warmupRec.UnexplainedReplayRows > 0 || warmupReplayed > maxWarmupReplays
		warmupFakeBad := fakeSrv != nil && (warmupUnique != warmupStats.recordsSubmitted ||
			(warmupHasRec && (warmupRec.MissingRows > 0 || warmupUnexpected > 0)) ||
			(!warmupReplayAllowed && (warmupCommitted != warmupStats.recordsSubmitted || warmupReplayed != 0 || warmupRec.UnexplainedReplayRows > 0)) ||
			(warmupReplayAllowed && warmupReplayExceedsObserved))
		if !cfg.AllowPartialFailures && (warmupStats.batchesFailed > 0 || warmupStats.rejectedRecords > 0 || warmupSendFailed > 0 || warmupEnqueueFailed > 0 || warmupTelem.RejectedRows > 0 || warmupTelem.QuarantinedRows > 0 || warmupAckBad || warmupFakeBad) {
			sendErr := fmt.Errorf(
				"collector warmup failed gate for %s (submitted=%d, otlp_rejected=%d, acked=%d, committed=%d, unique_committed=%d, replayed=%d, unexplained_replays=%d, retries=%d, uncertain_faults=%d, missing=%d, unexpected=%d, rejected=%d, quarantined=%d, send_failed=%d, enqueue_failed=%d)",
				signal, warmupStats.recordsSubmitted, warmupStats.rejectedRecords, warmupTelem.AcknowledgedRows, warmupCommitted, warmupUnique, warmupReplayed,
				warmupRec.UnexplainedReplayRows, warmupTelem.Retries, warmupUncertainFaults,
				warmupRec.MissingRows, warmupUnexpected,
				warmupTelem.RejectedRows, warmupTelem.QuarantinedRows, warmupSendFailed, warmupEnqueueFailed,
			)
			return SignalResult{}, errors.Join(warmupStats.firstErr, sendErr), sendErr
		}
		dispatchSeq.Store(0)
		if len(workerBatches) == 0 {
			makeBatch, err = newCollectorBatchBuilder(batchCfg, signal)
			if err != nil {
				return SignalResult{}, nil, err
			}
			steadyPartialMakeBatch = makeBatch
		}
		baseMetrics = warmupAfter
	}

	var (
		steadyBeforeSnap bqfake.TableStatsSnapshot
		steadySubmitted  *bqfake.SubmittedKeySet
		sinkAckedBefore  int64
		sinkAckedFn      func() int64
	)
	if fakeSrv != nil {
		fakeSrv.BeginUniqueAckedPhase(targetTableKey)
		steadyBeforeSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
		if canReconcile {
			steadySubmitted = bqfake.NewSubmittedKeySet()
		}
		sinkAckedBefore = steadyBeforeSnap.UniqueAckedRows
		sinkAckedFn = func() int64 {
			snap := fakeSrv.TableStatsSnapshotForTable(targetTableKey)
			if snap.UniqueSaturated {
				return math.MaxInt64
			}
			return snap.UniqueAckedRows
		}
	}
	cpuBeforeSec, cpuBeforeOK := readPIDCPUSeconds(pid)

	var (
		memMu        sync.Mutex
		lastRSSMB    float64
		peakRSSMB    float64
		memSampledOK bool
		stopMemCh    = make(chan struct{})
		memDoneWg    sync.WaitGroup
	)
	sampleMem := func() {
		rss, hwm, ok := readPIDMemoryMB(pid)
		memMu.Lock()
		if ok {
			memSampledOK = true
		}
		if rss > 0 {
			lastRSSMB = rss
		}
		if hwm > peakRSSMB {
			peakRSSMB = hwm
		}
		if rss > peakRSSMB {
			peakRSSMB = rss
		}
		memMu.Unlock()
	}
	sampleMem()
	memDoneWg.Add(1)
	go func() {
		defer memDoneWg.Done()
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopMemCh:
				return
			case <-ticker.C:
				sampleMem()
			}
		}
	}()
	stopMemSampler := sync.OnceFunc(func() {
		close(stopMemCh)
		memDoneWg.Wait()
	})
	defer stopMemSampler()

	phaseRunCtx := ctx
	if fakeSrv != nil {
		var cancelPhaseRun context.CancelFunc
		phaseRunCtx, cancelPhaseRun = context.WithCancel(ctx)
		defer cancelPhaseRun()
		fakeSrv.SetOnUniqueAckedSaturated(func(tbl string) {
			if tbl == "" || tbl == targetTableKey {
				cancelPhaseRun()
			}
		})
		defer fakeSrv.SetOnUniqueAckedSaturated(nil)
		if faultSimEnabled {
			fakeSrv.SetPeriodicFaults(ctx, targetTableKey, cfg.SimulateThrottleEvery, cfg.SimulateAckDelay)
		}
	}

	startWall := time.Now()
	steadyStats := runCollectorWorkerPhasePrepared(
		phaseRunCtx, cfg, signal, cfg.Duration, cfg.maxBatches,
		workerBatches, treeStride, 0,
		steadyPartialMakeBatch, tracesClient, logsClient, metricsClient, doneCh, &dispatchSeq,
		steadySubmitted, traceKeyOpts, logKeyOpts, metricKeyOpts,
	)
	phaseEnd := time.Now()
	preSaturated := fakeSrv != nil && fakeSrv.TableStatsSnapshotForTable(targetTableKey).UniqueSaturated
	var (
		afterMetrics  collectorMetricsSample
		idleBatchWait time.Duration
		drainErr      error
	)
	if preSaturated {
		mCtx, mCancel := context.WithTimeout(context.Background(), 2*time.Second)
		if mSample, mErr := scrapeCollectorMetrics(mCtx, metricsClientHTTP, metricsAddr, signal, meta.activeExporterID); mErr == nil {
			afterMetrics = mSample
		} else {
			afterMetrics = baseMetrics
		}
		mCancel()
	} else {
		afterMetrics, idleBatchWait, drainErr = drainCollectorPipelineWithBatchWait(
			ctx, metricsClientHTTP, metricsAddr, signal, meta.activeExporterID,
			baseMetrics, steadyStats.recordsSubmitted, drainTimeout, doneCh, &cmdWaitErr, diag,
			sinkAckedBefore, sinkAckedFn, batchWaitCfg,
		)
	}
	phaseElapsed := phaseEnd.Sub(startWall)
	totalElapsed := time.Since(startWall)
	elapsed := max(phaseElapsed, totalElapsed-idleBatchWait)
	if elapsed <= 0 {
		elapsed = time.Microsecond
	}

	var (
		cutoffSnap               bqfake.TableStatsSnapshot
		reconcileRes             bqfake.ReconciliationResult
		fakeUniqueAckedSaturated bool
	)
	if fakeSrv != nil {
		if steadySubmitted != nil && !steadyStats.hasPartialReject {
			cutoffSnap, reconcileRes = fakeSrv.ReconcileAndSnapshotForTable(targetTableKey, steadySubmitted)
		} else {
			cutoffSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
		}
		fakeUniqueAckedSaturated = cutoffSnap.UniqueSaturated || reconcileRes.Saturated
	}
	cpuAfterDrainSec, cpuAfterOK := readPIDCPUSeconds(pid)

	stopMemSampler()
	sampleMem()

	var satErr error
	if fakeUniqueAckedSaturated {
		satErr = formatUniqueAckedSaturatedErr(cutoffSnap, reconcileRes)
	}

	var throttleErr error
	if faultSimEnabled && cfg.SimulateThrottleEvery > 0 && steadyStats.recordsSubmitted > 0 {
		if (cutoffSnap.ThrottlesInjected - steadyBeforeSnap.ThrottlesInjected) == 0 {
			throttleErr = fmt.Errorf(
				"-simulate-throttle-every=%d never fired on destination table %q",
				cfg.SimulateThrottleEvery, meta.effectiveTable,
			)
		}
	}

	preDrainFirstErr := steadyStats.firstErr
	var (
		incompleteDrain bool
		drainWarning    string
	)
	if drainErr != nil {
		incompleteDrain = true
		drainWarning = drainErr.Error()
		steadyStats.batchesFailed = max(int64(1), steadyStats.batchesFailed)
		if steadyStats.firstErr == nil {
			steadyStats.firstErr = drainErr
		}
	}

	_ = conn.Close()

	var shutdownErr error
	childDone, shutdownErr = finalizeCollectorShutdown(cmd.Process, doneCh, &cmdWaitErr, ctx.Err(), diag)

	cpuUnavailable := !cpuBeforeOK || !cpuAfterOK
	var cpuDeltaSec float64
	if !cpuUnavailable {
		cpuDeltaSec = max(0.0, cpuAfterDrainSec-cpuBeforeSec)
	}

	telem, deltaSendFailed := diffCollectorTelemetry(baseMetrics, afterMetrics)
	deltaEnqueueFailed := max(int64(0), afterMetrics.EnqueueFailed-baseMetrics.EnqueueFailed)
	if steadyStats.rejectedRecords > telem.RejectedRows {
		telem.RejectedRows = steadyStats.rejectedRecords
	}
	if deltaSendFailed > 0 || deltaEnqueueFailed > 0 {
		if steadyStats.batchesFailed == 0 {
			steadyStats.batchesFailed = 1
		}
		if steadyStats.firstErr == nil {
			if deltaEnqueueFailed == 0 {
				steadyStats.firstErr = fmt.Errorf("collector exporter failed to send %d %s records", deltaSendFailed, signal)
			} else {
				steadyStats.firstErr = fmt.Errorf("collector exporter failed to send or enqueue %s records (send_failed=%d, enqueue_failed=%d)", signal, deltaSendFailed, deltaEnqueueFailed)
			}
		}
	}

	ackedRows := telem.AcknowledgedRows
	attemptedProtoBytes := telem.AppendBytesTotal
	var committedRows int64
	if fakeSrv != nil {
		committedRows = max(int64(0), cutoffSnap.AckedRows-steadyBeforeSnap.AckedRows)
		fakeAckedBytes := max(int64(0), cutoffSnap.AckedBytes-steadyBeforeSnap.AckedBytes)
		if attemptedProtoBytes == 0 {
			attemptedProtoBytes = fakeAckedBytes
			telem.AppendBytesTotal = fakeAckedBytes
		}
	}

	var (
		deliveredRows                 int64
		matchedRows                   int64
		replayedRows                  int64
		missingRows                   int64
		unexpectedRows                int64
		reconciled                    bool
		uniqueDeliveryVerified        bool
		observedUncertainCommitFaults int64
		observedUncertainCommitRows   int64
		observedDelayedAckFaults      int64
		unexplainedReplayRows         int64
		bytesPerRowUnavailable        bool
		bytesPerRow                   float64
		attemptedBytesPerAckedRow     float64
	)
	if ackedRows > 0 {
		attemptedBytesPerAckedRow = float64(attemptedProtoBytes) / float64(ackedRows)
	}

	if fakeSrv != nil {
		reconciled = steadySubmitted != nil && !steadyStats.hasPartialReject
		observedUncertainCommitFaults = max(int64(0), cutoffSnap.TriggeredUncertainCommitFaults-steadyBeforeSnap.TriggeredUncertainCommitFaults)
		observedUncertainCommitRows = max(int64(0), cutoffSnap.TriggeredUncertainCommitRows-steadyBeforeSnap.TriggeredUncertainCommitRows)
		observedDelayedAckFaults = max(int64(0), cutoffSnap.TriggeredDelayedAckFaults-steadyBeforeSnap.TriggeredDelayedAckFaults)
		replayTolerance := faultSimEnabled && (telem.Retries > 0 || observedUncertainCommitFaults > 0)
		rawUniqueRows := max(int64(0), cutoffSnap.UniqueAckedRows-steadyBeforeSnap.UniqueAckedRows)
		rawUniqueBytes := max(int64(0), cutoffSnap.UniqueAckedBytes-steadyBeforeSnap.UniqueAckedBytes)
		nullIDRepeatRows := max(int64(0), cutoffSnap.NullIDRepeatRows-steadyBeforeSnap.NullIDRepeatRows)
		nullIDRepeatBytes := max(int64(0), cutoffSnap.NullIDRepeatBytes-steadyBeforeSnap.NullIDRepeatBytes)
		var deliveredBytes int64
		deliveredRows, deliveredBytes, replayedRows, unexpectedRows = computeFakePhaseDeliveryStats(
			committedRows, rawUniqueRows, rawUniqueBytes,
			nullIDRepeatRows, nullIDRepeatBytes,
			reconcileRes, reconciled, replayTolerance,
		)
		if reconciled {
			matchedRows = reconcileRes.MatchedRows
		}
		missingRows = reconcileRes.MissingRows
		unexplainedReplayRows = reconcileRes.UnexplainedReplayRows
		uniqueDeliveryVerified = !fakeUniqueAckedSaturated && reconciled
		if deliveredRows > 0 {
			bytesPerRow = float64(deliveredBytes) / float64(deliveredRows)
		}
	} else {
		deliveredRows = min(ackedRows, steadyStats.recordsSubmitted)
		replayedRows = max(int64(0), ackedRows-steadyStats.recordsSubmitted)
		if telem.Retries > 0 || deltaSendFailed > 0 || deltaEnqueueFailed > 0 || telem.RejectedRows > 0 || telem.QuarantinedRows > 0 ||
			incompleteDrain || replayedRows > 0 || (steadyStats.recordsSubmitted > 0 && ackedRows < steadyStats.recordsSubmitted) ||
			(ackedRows > 0 && (!afterMetrics.HasAppendBytesMetric || attemptedProtoBytes <= 0)) {
			bytesPerRowUnavailable = true
		} else if ackedRows > 0 {
			bytesPerRow = float64(attemptedProtoBytes) / float64(ackedRows)
		}
		if ackedRows > 0 && (!afterMetrics.HasAppendBytesMetric || attemptedProtoBytes <= 0) {
			attemptedBytesPerAckedRow = 0
		}
	}
	telem.ReplayedRows = replayedRows

	elapsedSec := elapsed.Seconds()
	rowsPerSec := float64(deliveredRows) / elapsedSec
	var wireMBPerSec float64
	if !bytesPerRowUnavailable {
		wireMBPerSec = (bytesPerRow * float64(deliveredRows)) / (1024.0 * 1024.0) / elapsedSec
	}

	var byteLayers *ByteLayersSummary
	if steadyStats.dispatchedRecords > 0 && bytesPerRow > 0 {
		dispatched := dispatchedByteTotals{
			sourceBytes: steadyStats.dispatchedSourceBytes,
			otlpBytes:   steadyStats.dispatchedOTLPBytes,
			records:     steadyStats.dispatchedRecords,
		}
		byteLayers = buildByteLayersSummaryFromMeasured(dispatched, bytesPerRow)
		if !useBQFake && byteLayers != nil {
			if hasUnroutedCustomCollectorEndpoint(meta.effectiveEndpoint) {
				byteLayers.BQStorageQueryNote = "INFORMATION_SCHEMA.TABLE_STORAGE lookup skipped: collector exporter uses custom endpoint.url or without_authentication without endpoint.admin_url"
			} else {
				populateLiveTableStorageWithCollectorOptions(ctx, cfg, meta.effectiveTable, &meta.effectiveEndpoint, &meta.effectiveCredentials, byteLayers)
			}
		}
	}

	var cpuCoresUsed, cpuCoresPer10k float64
	if !cpuUnavailable {
		cpuCoresUsed = cpuDeltaSec / elapsedSec
		if rowsPerSec > 0 {
			cpuCoresPer10k = cpuCoresUsed / (rowsPerSec / 10000.0)
		}
	}

	res := SignalResult{
		Signal:                        signal,
		Mode:                          cfg.Mode,
		WorkloadProfile:               cfg.WorkloadProfile,
		StreamPoolSize:                meta.effectiveStreamPoolSize,
		ConnectionPoolSize:            meta.effectiveConnectionPoolSize,
		Workers:                       cfg.Workers,
		BatchSize:                     cfg.BatchSize,
		PayloadBytes:                  cfg.PayloadBytes,
		Redaction:                     meta.effectiveRedaction,
		Backpressure:                  meta.effectiveBackpressure,
		ElapsedSeconds:                round2(elapsedSec),
		BatchesAttempted:              steadyStats.batchesAttempted,
		BatchesSucceeded:              steadyStats.batchesSucceeded,
		BatchesFailed:                 steadyStats.batchesFailed,
		RecordsAttempted:              steadyStats.recordsAttempted,
		RecordsSubmitted:              steadyStats.recordsSubmitted,
		DeliveredRows:                 deliveredRows,
		MatchedRows:                   matchedRows,
		MissingRows:                   missingRows,
		UnexpectedRows:                unexpectedRows,
		Reconciled:                    reconciled,
		UniqueDeliveryVerified:        uniqueDeliveryVerified,
		ObservedUncertainCommitFaults: observedUncertainCommitFaults,
		ObservedUncertainCommitRows:   observedUncertainCommitRows,
		ObservedDelayedAckFaults:      observedDelayedAckFaults,
		UnexplainedReplayRows:         unexplainedReplayRows,
		AchievedRowsPerSec:            round2(rowsPerSec),
		WireMBPerSec:                  round2(wireMBPerSec),
		BytesPerRow:                   round2(bytesPerRow),
		BytesPerRowUnavailable:        bytesPerRowUnavailable,
		AttemptedBytesPerAckedRow:     round2(attemptedBytesPerAckedRow),
		IncompleteDrain:               incompleteDrain,
		DrainWarning:                  drainWarning,
		Latency:                       steadyStats.latencyHist.Summary(),
		Memory: MemorySummary{
			HeapAllocBytes:      afterMetrics.HeapAllocBytes,
			HeapAllocMB:         round2(float64(afterMetrics.HeapAllocBytes) / (1024.0 * 1024.0)),
			SysMB:               round2(lastRSSMB),
			PeakRSSMB:           round2(peakRSSMB),
			PeakRSSUnavailable:  !memSampledOK,
			CPUUnavailable:      cpuUnavailable,
			CPUSeconds:          round2(cpuDeltaSec),
			CPUCoresUsed:        round2(cpuCoresUsed),
			CPUCoresPer10kRowsS: round2(cpuCoresPer10k),
		},
		Telemetry:  telem,
		ByteLayers: byteLayers,
	}
	var cutoffHardErrs []error
	if satErr != nil {
		cutoffHardErrs = append(cutoffHardErrs, satErr)
	}
	if drainErr != nil && !cfg.AllowPartialFailures {
		cutoffHardErrs = append(cutoffHardErrs, drainErr)
	}
	if throttleErr != nil {
		cutoffHardErrs = append(cutoffHardErrs, throttleErr)
	}
	if shutdownErr != nil {
		cutoffHardErrs = append(cutoffHardErrs, shutdownErr)
	}
	if len(cutoffHardErrs) > 0 {
		hardErr := errors.Join(cutoffHardErrs...)
		return res, errors.Join(preDrainFirstErr, hardErr), hardErr
	}
	return res, steadyStats.firstErr, nil
}
