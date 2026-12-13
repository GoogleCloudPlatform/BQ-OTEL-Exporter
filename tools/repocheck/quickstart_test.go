// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/validate"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const quickstartRelPath = "docs/quickstart.md"

var (
	markdownLinkRE                = regexp.MustCompile(`!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)
	htmlAnchorIDRE                = regexp.MustCompile(`<a\s+(?:id|name)="([^"]+)"`)
	tfVarDeclRE                   = regexp.MustCompile(`(?m)^variable\s+"([A-Za-z0-9_]+)"\s*\{`)
	tfVarUsageRE                  = regexp.MustCompile(`(?:^|[\s(` + "`" + `])-var(?:=|\s+)(?:"|')?([A-Za-z0-9_]+)=`)
	helmSetUsageRE                = regexp.MustCompile(`--set(?:\s+|=)([A-Za-z0-9_.-]+)=`)
	cliGoRunModulePkgRE           = regexp.MustCompile(`^github\.com/GoogleCloudPlatform/BQ-OTEL-Exporter/(cmd/bq-[a-z-]+)$`)
	cliGoRunLocalPkgRE            = regexp.MustCompile(`^(cmd/bq-[a-z-]+)$`)
	cliFlagNameRE                 = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	cliFlagTokenRE                = regexp.MustCompile(`(?:^|[\s(` + "`" + `])--?([a-z][a-z0-9-]*)(?:=|\b)`)
	cdDeployTerraform             = regexp.MustCompile(`(?m)^\s*cd\s+deploy/terraform\b`)
	validateChecksArg             = regexp.MustCompile(`-checks=([a-z,-]+)`)
	fencedCodeHeaderRE            = regexp.MustCompile("^```([A-Za-z0-9_-]*)\\s*$")
	collectorImageRefRE           = regexp.MustCompile(`ghcr\.io/googlecloudplatform/bq-otel-collector(?::([^\s` + "`" + `"'()]+))?`)
	heredocStartRE                = regexp.MustCompile(`<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)(['"]?)`)
	jsonTraceIDVarRE              = regexp.MustCompile(`"traceId"\s*:\s*"(\$[A-Za-z_][A-Za-z0-9_]*)"`)
	jsonSpanIDVarRE               = regexp.MustCompile(`"spanId"\s*:\s*"(\$[A-Za-z_][A-Za-z0-9_]*)"`)
	bqTraceIDParamRE              = regexp.MustCompile(`--parameter(?:=|\s+)"?trace_id:(?:(?i:STRING))?:(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)"?`)
	bqSpanIDParamRE               = regexp.MustCompile(`--parameter(?:=|\s+)"?span_id:(?:(?i:STRING))?:(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)"?`)
	bqParamToggleRE               = regexp.MustCompile(`(--parameter(?:=|\s+)"?(?:trace_id|span_id):)(?:(?i:STRING))?(:(\$\{?(?:SPAN_TRACE_ID|SPAN_ID|LOG_TRACE_ID|LOG_SPAN_ID)\}?)"?)`)
	bqParamSepToggleRE            = regexp.MustCompile(`--parameter(=| )"`)
	bucketPreexistRE              = regexp.MustCompile(`(?i)(must\s+(already\s+)?exist|already\s+exists?|pre-?exist(?:ing)?|existing\s+[^.\n]*bucket|create\s+(?:a|the)\s+[^.\n]*bucket\s+first)`)
	trackBAutoCreateRE            = regexp.MustCompile(`(?m)^    auto_create:\n(?:      [^\n]*\n)+`)
	otlpURLVarUsageRE             = regexp.MustCompile(`\$\{?OTLP_HTTP_URL\}?/`)
	otlpURLDefaultRE              = regexp.MustCompile(`(?m)^(?:export\s+)?OTLP_HTTP_URL="?\$\{OTLP_HTTP_URL:-http://localhost:4318\}"?\s*$`)
	guardedAuthArgsRE             = regexp.MustCompile(`\$\{AUTH_ARGS\[@\]\+"\$\{AUTH_ARGS\[@\]\}"\}`)
	unguardedAuthArgsRE           = regexp.MustCompile(`(?:^|\s)"\$\{AUTH_ARGS\[@\]\}"(?:\s|$)`)
	curlDataBinaryRE              = regexp.MustCompile(`(?:^|\s)--data-binary(?:\s+|=)@-(?:\s|$)`)
	sqlStartTimeColRE             = regexp.MustCompile(`\bstart_time\b`)
	sqlTimestampColRE             = regexp.MustCompile(`\btimestamp\b`)
	sqlTraceIDPredRE              = regexp.MustCompile(`\btrace_id\s*=\s*@trace_id\b`)
	sqlSpanIDPredRE               = regexp.MustCompile(`\bspan_id\s*=\s*@span_id\b`)
	bareTFCommandRE               = regexp.MustCompile(`(?m)^\s*terraform\s+(init|apply|state)\b`)
	inlineCodeSpanRE              = regexp.MustCompile("`([^`\\n]+)`")
	bareInlineTFCommandRE         = regexp.MustCompile(`(?:^|[\s;&|])terraform\s+(?:init\b|state\s+[a-z]+\b|apply\s+\S)`)
	imperativeBareInlineTFRE      = regexp.MustCompile("(?i)\\b(?:run|re-?run|retry|execute|invoke)\\s+`terraform\\s+(?:apply|plan|destroy|validate|output)\\b[^`\\n]*`")
	shellVarAssignRE              = regexp.MustCompile(`([A-Z][A-Z0-9_]*)=([^;\n]+)`)
	shellVarTokenRE               = regexp.MustCompile(`\$\{?[A-Z][A-Z0-9_]*\}?`)
	balancedShellVarTokenRE       = regexp.MustCompile(`(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)`)
	gcloudRunProxyCmdRE           = regexp.MustCompile("gcloud run services proxy [^`\\n]+--port=4318")
	hexIDRE                       = regexp.MustCompile(`^[0-9a-f]+$`)
	smokeLogURLRE                 = regexp.MustCompile(`"\$\{?OTLP_HTTP_URL\}?/v1/logs"`)
	smokeLogDataBinaryRE          = regexp.MustCompile(`--data-binary @- ("\$\{?OTLP_HTTP_URL\}?/v1/logs")`)
	smokeLogHeredocRE             = regexp.MustCompile(`("\$\{?OTLP_HTTP_URL\}?/v1/logs")\s+<<EOF`)
	smokeLogQueryBlockRE          = regexp.MustCompile(`(?m)^(?:#[^\n]*\n)?bq query[^\n]*\\\n[^\n]*\$LOG_TRACE_ID[^\n]*\\\n[^\n]*otel_logs_dedup[^\n]*\n`)
	smokeOTLPDefaultLineRE        = regexp.MustCompile(`(?m)^(?:export\s+)?OTLP_HTTP_URL=[^\n]*\n`)
	gkeRoleArgRE                  = regexp.MustCompile(`--role(?:=|\s+)roles/iam\.workloadIdentityUser`)
	gkeProjectPoolRE              = regexp.MustCompile(`\$\{?GKE_PROJECT\}?\.svc\.id\.goog`)
	gkeProjectAssignLineRE        = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?GKE_PROJECT=[^\n]*\n`)
	bqLogSpanIDParamRE            = regexp.MustCompile(`--parameter(?:=|\s+)"?span_id:(?:(?i:STRING))?:\$\{?LOG_SPAN_ID\}?"?`)
	composeForegroundLineRE       = regexp.MustCompile(`(?m)^  [^\n]*(?:foreground|second shell)[^\n]*\n`)
	bashOnlySyntaxRE              = regexp.MustCompile(`(?:\b[A-Za-z_][A-Za-z0-9_]*=\(|\$\{[A-Za-z_][A-Za-z0-9_]*\[@\]|\[\[\s|\bset\b[^\n]*pipefail)`)
	standaloneLogsOnlyScopeRE     = regexp.MustCompile(`(?i)(?:(?:standalone|docker\s+compose|compose)(?:[^.\n]|\.\S)*logs-only|logs-only(?:[^.\n]|\.\S)*(?:standalone|docker\s+compose|compose))`)
	dockerComposeUpCmdRE          = regexp.MustCompile(`(?i)\bdocker(?:\s+compose|-compose)\b[^\n]*\bup\b`)
	composeUpSubcmdRE             = regexp.MustCompile(`^([ \t]*docker(?:\s+compose|-compose)\b[^\n]*?\bup\b)([^\n]*)$`)
	wordTracesRE                  = regexp.MustCompile(`(?i)\btraces\b`)
	wordLogsRE                    = regexp.MustCompile(`(?i)\blogs\b`)
	wordMetricsRE                 = regexp.MustCompile(`(?i)\bmetrics\b`)
	allThreeSignalsRE             = regexp.MustCompile(`(?i)\ball\s+three\s+(?:signal\s+)?(?:pipelines?|tables?)`)
	helmThreeSignalsListRE        = regexp.MustCompile("(?i)(always\\s+(?:renders|wires)\\s+)(`?)(traces|logs|metrics)(`?),\\s*(`?)(traces|logs|metrics)(`?)(,?\\s+and\\s+)(`?)(traces|logs|metrics)(`?)")
	helmOrGKETargetRE             = regexp.MustCompile(`(?i)\b(?:helm|gke|kubernetes)\b`)
	signalsLogsFlagRE             = regexp.MustCompile(`(?i)--?signals(?:=|\s+)(?:["']?)logs(?:["']?)(?:,(?:\s|$)|[^,\w]|$)`)
	signalsConjSplitRE            = regexp.MustCompile(`(?i),\s*(?:but|however|whereas|while|and)\b|\b(?:but|however|whereas)\b`)
	contrastConjSplitRE           = regexp.MustCompile(`(?i),\s*(?:but|however|whereas|while)\b|\b(?:but|however|whereas)\b`)
	signalsOtherFlagRE            = regexp.MustCompile(`(?:^|[\s(` + "`" + `])--?[a-z][a-z0-9-]*(?:=|\b)`)
	signalsDoesNotApplyHelmRE     = regexp.MustCompile(`(?i)\b(?:does\s+not|doesn't|do\s+not|don't)\s+apply\s+to\s+(?:helm|gke|kubernetes)(?:\s*(?:/|\bor\b|\band\b)\s*(?:helm|gke|kubernetes))*\b`)
	signalsNegatedUseItRE         = regexp.MustCompile(`(?i)\b(?:(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|not\s+to)\s+(?:use|add|pass|run|set|include|specify)|avoid\s+(?:(?:using|adding|passing|running|setting|including|specifying)\b|(?:it|this|that)\b))`)
	signalsOmitUseItRE            = regexp.MustCompile(`(?i)\b(?:skip|skipping|omit|omitting|drop|dropping|leave\s+out|remove|removing)\s+(?:it|this|that|(?:the\s+(?:same\s+)?|(?:this|that)\s+)(?:flag|option))`)
	signalsAnaphoricUseRE         = regexp.MustCompile(`(?i)\b(?:(?:use|add|pass|run|set|include|specify|apply)\s+(?:it|this|that|(?:the\s+(?:same\s+)?|(?:this|that)\s+)(?:flag|option))|(?:also|too)\s+(?:use|add|pass|run|set|include|specify|apply)\b)`)
	skipVerbRE                    = regexp.MustCompile(`(?i)\b(?:skips?|skipping|skipped|omits?|omitting|omitted)\b`)
	negatedSendVerbRE             = regexp.MustCompile(`(?i)\b(?:(?:(?:never|do\s+not|don't|does\s+not|doesn't|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|not\s+to)\s+(?:(?:need|have)\s+to\s+)?|no\s+need\s+to\s+)(?:[a-z]+ly\s+)?(?:send|post|run|execute|issue|query)|avoid\s+(?:[a-z]+ly\s+)?(?:sending|posting|running|executing|issuing|querying))\b`)
	negatedSendPassiveRE          = regexp.MustCompile(`(?i)\b(?:(?:should|must|can|will)\s+(?:not|never)\s+be|(?:shouldn't|mustn't|cannot|can't|won't|never|not)\s+be|(?:isn't|aren't|is\s+not|are\s+not))\s+(?:sent|posted|emitted|run|executed|queried)\b`)
	negatedSubjectPassiveRE       = regexp.MustCompile("(?i)\\b(?:no|zero)\\s+(?:(?:http|otlp(?:/http)?|test|smoke)\\s+)*(?:`?(?:/v1/)?traces?`?(?:\\s+(?:post|posts|payloads?|requests?|queries?|checks?|steps?))?|`?spans?`?(?:\\s+(?:post|posts|payloads?|requests?|queries?|checks?))?|`?otel_spans(?:_dedup)?`?(?:\\s+quer(?:y|ies))?)\\s+(?:(?:should|must|can|will|need(?:s)?\\s+to|have\\s+to|has\\s+to)\\s+be|are|is)\\s+(?:sent|posted|emitted|run|executed|queried)\\b")
	negatedSendWrongDestRE        = regexp.MustCompile(`(?i)(?:\b(?:to|on|at|over|via|using)\s+(?:(?:the|a|an)\s+)?(?:(?:wrong|incorrect|mismatched|external|unauthenticated|public|grpc)\s+(?:port|endpoint|url|address|service|host|listener|receiver|protocol)|grpc(?:\s+port)?|port\s+4317\b|:4317\b|http(?:/1\.1)?\s+port\s+4317\b)|\bto\s+` + "`?" + `(?::4317\b|4317\b|localhost:4317\b))`)
	negatedSendValidDestRE        = regexp.MustCompile(`(?i)(?:\b(?:port\s+)?4318\b|:4318\b|\b(?:over|via|using)\s+(?:(?:the|an?)\s+)?(?:otlp/)?http(?:/1\.1)?\b|\b(?:to|on|at)\s+(?:(?:the|an?)\s+)?(?:otlp/)?http(?:/1\.1)?(?:\s+(?:endpoint|url|address|service|host|listener|receiver|protocol|port\s+4318)|\s+(?:or|and|nor))\b|\b(?:or|and|nor)\s+(?:(?:over|via|using|to|on|at)\s+)?(?:(?:the|an?)\s+)?(?:otlp/)?http(?:/1\.1)?\b|\b(?:to|or|and|nor)\s+` + "`?" + `/v1/traces\b|\b(?:(?:or|and|nor)\s+(?:(?:to|on|at)\s+)?(?:(?:the|an?)\s+)?|to\s+(?:(?:the|an?)\s+)?)(?:bigquery|collector)\b)`)
	skipPassiveVerbRE             = regexp.MustCompile(`(?i)^(?:skipped|omitted)$`)
	skipIntransitiveAfterRE       = regexp.MustCompile(`(?i)^\s*(?:$|[.,:;!)]|—|(?:only\s+)?(?:on|for|with|in)\b)`)
	skipObjectStopRE              = regexp.MustCompile(`(?i)(?:[,;.]|—|\b(?:if|when|unless|because|since|before|after|while|where)\b)`)
	skipTraceTargetRE             = regexp.MustCompile(`(?i)(?:/v1/(?:traces|logs|metrics)\b|\b(?:traces?|spans?|otel_spans(?:_dedup)?|otel_logs(?:_dedup)?|otel_metrics(?:_dedup)?|logs?|metrics?|smoke|posts?|validat(?:e|ion|ing)|checks?|quer(?:y|ies)|it|this|these|those|both|curls?|bq|steps?|commands?|requests?)\b)`)
	skipSetupOnlyTargetRE         = regexp.MustCompile(`(?i)\b(?:port-?forward(?:ing)?|proxy)\b`)
	skipExplicitSignalTargetRE    = regexp.MustCompile(`(?i)(?:/v1/(?:traces|logs|metrics)\b|\b(?:traces?|spans?|otel_spans(?:_dedup)?|otel_logs(?:_dedup)?|otel_metrics(?:_dedup)?|logs?|metrics?|smoke|posts?|validat(?:e|ion|ing)|checks?|quer(?:y|ies)|curls?|bq)\b)`)
	negationBeforeVerbRE          = regexp.MustCompile(`(?i)\b(?:(?:never|do\s+not|don't|does\s+not|doesn't|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|not(?:\s+to)?)\s+(?:(?:be|being)\s+)?|(?:is|are|was|were|should|must|can|will)\s+(?:not|never)\s+(?:(?:be|being)\s+)?|(?:isn't|aren't|wasn't|weren't)\s+(?:being\s+)?|avoid\s+|without\s+)$`)
	negationBeforeWithoutRE       = regexp.MustCompile(`(?i)\b(?:never|do\s+not|don't|does\s+not|doesn't|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|not(?:\s+to)?)\s+(?:[a-z][a-z0-9_-]*\s+){1,3}$`)
	negatedSignalsLogsRE          = regexp.MustCompile("(?i)(?:\\b(?:(?:never|do\\s+not|don't|must\\s+not|mustn't|should\\s+not|shouldn't|not\\s+to)\\s+(?:use|add|pass|run|set|include|specify)|avoid(?:\\s+(?:using|adding|passing|running|setting|including|specifying))?)\\s+(?:(?:the\\s+)?(?:(?:flag|option)\\s+)?)`?--?signals(?:=|\\s+)(?:[\"']?)logs(?:[\"']?)(?:,(?:\\s|$)|[^,\\w]|$)|--?signals(?:=|\\s+)(?:[\"']?)logs(?:[\"']?)(?:,(?:\\s|$)|[^,\\w]|$)[^.\\n;,—(]*\\b(?:does\\s+not|doesn't|do\\s+not|don't)\\s+apply\\s+to\\s+(?:helm|gke|kubernetes)(?:\\s*(?:/|\\bor\\b|\\band\\b)\\s*(?:helm|gke|kubernetes))*\\b)")
	validateSignalsArgRE          = regexp.MustCompile(`(?:^|[\s(` + "`" + `])--?signals=(?:"([^"\n]*)"|'([^'\n]*)'|([^\s"'` + "`" + `);]*))`)
	notForHelmRE                  = regexp.MustCompile(`(?i)(?:\bnot\s+(?:for|on|with)|(?:^|[,;(—]\s*)\bnot|\b(?:rather|other)\s+than(?:\s+(?:for|on|with))?|\binstead\s+of(?:\s+(?:for|on|with))?|\bexcept(?:\s+(?:for|on|with))?|\bexcluding|\bunlike(?:\s+(?:for|on|with|in))?|\bcompared\s+(?:to|with)(?:\s+(?:for|on|with|in))?|\bas\s+opposed\s+to(?:\s+(?:for|on|with|in))?)\s+(?:helm|gke|kubernetes)(?:\s*(?:/|\bor\b|\band\b)\s*(?:helm|gke|kubernetes))*\b`)
	negatedTargetRE               = regexp.MustCompile(`(?i)(?:^not\b|\b(?:never|do\s+not|don't|must\s+not|should\s+not|except|rather\s+than|instead\s+of|excluding|unlike|compared\s+(?:to|with)|as\s+opposed\s+to)\b)`)
	nonHelmSkipTargetRE           = regexp.MustCompile(`(?i)\b(?:standalone|compose|docker\s+compose|auto_create\s+sandbox|logs-only\s+sandbox)\b`)
	allDeploymentsScopeRE         = regexp.MustCompile(`(?i)\b(?:all\s+(?:deployments?|tracks?|environments?|modes?|configs?|configurations?)|every\s+(?:deployment|track|environment|mode)|both\s+(?:tracks?|deployments?|modes?))\b`)
	negatedAllDeploymentsRE       = regexp.MustCompile(`(?i)\b(?:(?:not|never)(?:\s+(?:for|on|in|across))?|(?:do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|avoid)(?:\s+\S+){0,3}\s+(?:for|on|in|across)|neither)\s+(?:all|every|both)\s+(?:deployments?|tracks?|environments?|modes?|configs?|configurations?)\b`)
	comparisonPreambleRE          = regexp.MustCompile(`(?i)^\s*(?:unlike|compared\s+(?:to|with)|as\s+opposed\s+to)\s+[^,;—]+[,;—]\s*`)
	standaloneOmitSignalsLogsRE   = regexp.MustCompile("(?i)\\b(?:skip|skipping|omit|omitting|drop|dropping|leave\\s+out|remove|removing|without)\\s+(?:(?:the\\s+)?(?:(?:flag|option)\\s+)?)`?--?signals(?:=|\\s+)(?:[\"']?)logs(?:[\"']?)(?:,(?:\\s|$)|[^,\\w]|$)")
	cloudRunTargetRE              = regexp.MustCompile(`(?i)\bcloud\s+run\b`)
	standaloneShellGuardRE        = regexp.MustCompile(`(?i)\b(?:standalone|compose|docker[-_ ]?compose|logs[-_ ]?only)\b`)
	deploymentSelectorVarRE       = regexp.MustCompile(`(?i)(?:^|_)(?:collector|deploy(?:ment)?|runtime|track|target|platform|install(?:ation)?|mode)(?:$|_)`)
	nonDeploymentSelectorVarRE    = regexp.MustCompile(`(?i)(?:^|_)(?:validat(?:e|ion|or)|profile|filter|signals?|checks?|preset|suite|scope)(?:$|_)`)
	helmShellGuardRE              = regexp.MustCompile(`(?i)\b(?:helm|gke|k8s|kubernetes)\b`)
	negatedExclusionVerbRE        = regexp.MustCompile(`(?i)\b(?:(?:never|do\s+not|don't|does\s+not|doesn't|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|not\s+to)\s+(?:skip|omit|drop|disable|exclude)|avoid\s+(?:skipping|omitting|dropping|disabling|excluding))\b`)
	negativeThreeSignalsRE        = regexp.MustCompile(`(?i)(?:\bonly\s+logs\b|\blogs[\s-]+only\b|\b(?:not|no|without|never|doesn't|don't|cannot|can't|won't|mustn't|shouldn't|drops?|skips?|omits?|disables?|excludes?|excluding|instead\s+of|rather\s+than|as\s+opposed\s+to|in\s+place\s+of|except(?:\s+for)?)\b[^.\n;]*(?:\btraces\b|\blogs\b|\bmetrics\b|\ball\s+three\s+(?:signal\s+)?(?:pipelines?|tables?)\b))`)
	helmInstallLineRE             = regexp.MustCompile(`helm\s+(?:upgrade|install)[^\n]*deploy/helm/bigquery-otel-collector`)
	tfHCLServiceAccountIDAssignRE = regexp.MustCompile(`(?m)^\s*service_account_id\s*=\s*(.+)$`)
	tfHCLQuotedLiteralRE          = regexp.MustCompile(`^"([^"\\\n]*)"(?:\s*(?:#|//).*)?$`)
	parentheticalRE               = regexp.MustCompile(`\([^()\n]*\)`)
	bqProjectVarRE                = regexp.MustCompile(`(?:\$\{BQ_PROJECT\}|\$BQ_PROJECT\b)`)
	gkeProjectPlainOrBracedRE     = regexp.MustCompile(`(?:\$\{GKE_PROJECT\}|\$GKE_PROJECT\b)`)
	gkeMemberBracketRE            = regexp.MustCompile(`(\.svc\.id\.goog)\[[^\]]+\]`)
	gkeMemberKSARE                = regexp.MustCompile(`(\.svc\.id\.goog\[[^/\]]+/)([^\]]+)(\])`)
	deployInlineRunTFApplyRE      = regexp.MustCompile("(?i)(\\b(?:run|re-?run|retry|execute|invoke)\\s+)?`terraform\\s+-chdir=deploy/terraform\\s+apply((?:\\s+[^`\\n]+)?)`")
	deployCMEKStateRmRE           = regexp.MustCompile("\\(\\s*(?:run\\s+)?`terraform\\s+-chdir=deploy/terraform\\s+state\\s+rm\\s+'google_kms_crypto_key_iam_member\\.bq_encryptor\\[0\\]'`")
)

type quickstartInputs struct {
	repoRoot                  string
	highVolExampleYAML        string
	tfVariables               map[string]bool
	tfDefaultServiceAccountID string
	helmValues                map[string]any
	helmChart                 map[string]any
	helmKSASuffix             string
	cliFlags                  map[string]map[string]bool
	exporterKeys              map[string]bool
}

type fencedBlock struct {
	lang          string
	body          string
	precedingText string
}

type smokeCurlCmd struct {
	command       string
	body          string
	quotedHeredoc bool
}

func loadQuickstartInputs(t *testing.T) quickstartInputs {
	t.Helper()
	repoRoot := testsupport.RepoRoot(t)

	tfFiles, err := filepath.Glob(filepath.Join(repoRoot, "deploy", "terraform", "*.tf"))
	if err != nil {
		t.Fatalf("globbing deploy/terraform/*.tf: %v", err)
	}
	if len(tfFiles) == 0 {
		t.Fatal("no Terraform .tf files found under deploy/terraform")
	}
	tfVars := map[string]bool{}
	for _, tfPath := range tfFiles {
		raw, rerr := os.ReadFile(tfPath)
		if rerr != nil {
			t.Fatalf("reading %s: %v", tfPath, rerr)
		}
		for _, m := range tfVarDeclRE.FindAllStringSubmatch(docsNormalizeEOL(string(raw)), -1) {
			tfVars[m[1]] = true
		}
	}
	if len(tfVars) == 0 {
		t.Fatal("no Terraform variables parsed from deploy/terraform/*.tf")
	}

	helmRaw := docsNormalizeEOL(testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/values.yaml"))
	helmValues := testsupport.ParseYAMLMap(t, "deploy/helm/bigquery-otel-collector/values.yaml", helmRaw)

	chartRaw := docsNormalizeEOL(testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/Chart.yaml"))
	helmChart := testsupport.ParseYAMLMap(t, "deploy/helm/bigquery-otel-collector/Chart.yaml", chartRaw)

	cliDirs := []string{
		"cmd/bq-otel-validate",
		"cmd/bq-otel-testbench",
		"cmd/bq-quarantine-replay",
	}
	cliFlags := make(map[string]map[string]bool, len(cliDirs))
	for _, dir := range cliDirs {
		flags := extractFlags(t, dir)
		if len(flags) == 0 {
			t.Fatalf("no flags extracted from %s/main.go", dir)
		}
		set := make(map[string]bool, len(flags))
		for _, f := range flags {
			set[f] = true
		}
		cliFlags[dir] = set
	}

	tfVarsText := docsNormalizeEOL(testsupport.ReadRepoText(t, "deploy/terraform/variables.tf"))
	saVarBlock := testsupport.TerraformBlock(tfVarsText, `variable "service_account_id"`)
	tfDefaultSA := strings.Trim(testsupport.TerraformAttribute(saVarBlock, "default"), `"`)
	if tfDefaultSA == "" {
		t.Fatal(`deploy/terraform/variables.tf variable "service_account_id" missing string default`)
	}

	helmSATmpl := docsNormalizeEOL(testsupport.ReadRepoText(t, "deploy/helm/bigquery-otel-collector/templates/serviceaccount.yaml"))
	helmKSASuffix := testsupport.FirstCapture(`printf "%s(-[a-z0-9-]+)" \.Release\.Name`, helmSATmpl)
	if helmKSASuffix == "" {
		t.Fatal("deploy/helm/bigquery-otel-collector/templates/serviceaccount.yaml missing expected Release.Name KSA suffix template")
	}

	return quickstartInputs{
		repoRoot:                  repoRoot,
		highVolExampleYAML:        docsNormalizeEOL(testsupport.ReadRepoText(t, "example/otel-collector-high-volume-logs.yaml")),
		tfVariables:               tfVars,
		tfDefaultServiceAccountID: tfDefaultSA,
		helmValues:                helmValues,
		helmChart:                 helmChart,
		helmKSASuffix:             helmKSASuffix,
		cliFlags:                  cliFlags,
		exporterKeys:              exporterKeySet(),
	}
}

func expectedHelmImageTag(values, chart map[string]any) (string, error) {
	if imageMap, ok := values["image"].(map[string]any); ok {
		if tag, ok := imageMap["tag"].(string); ok && strings.TrimSpace(tag) != "" {
			return strings.TrimSpace(tag), nil
		}
	}
	if appVersion, ok := chart["appVersion"].(string); ok && strings.TrimSpace(appVersion) != "" {
		return strings.TrimSpace(appVersion), nil
	}
	return "", errors.New("Helm values.yaml image.tag and Chart.yaml appVersion are both empty")
}

// stripBlockquotePrefix strips leading Markdown blockquote markers (`>` with
// up to 3 leading spaces and at most one optional space per `>` level per
// CommonMark §5.1) and returns the number of blockquote levels removed along
// with the remaining content, preserving significant indentation (e.g. YAML).
func stripBlockquotePrefix(line string) (int, string) {
	depth := 0
	s := line
	for {
		lead := 0
		for lead < len(s) && lead < 3 && s[lead] == ' ' {
			lead++
		}
		if lead >= len(s) || s[lead] != '>' {
			break
		}
		depth++
		s = s[lead+1:]
		s = strings.TrimPrefix(s, " ")
	}
	return depth, s
}

func extractFencedBlocks(doc string) []fencedBlock {
	var blocks []fencedBlock
	var buf strings.Builder
	var proseBuf strings.Builder
	inFence := false
	fenceBQDepth := 0
	prevWasBlank := false
	lang := ""
	for _, line := range docsLines(doc) {
		bqDepth, stripped := stripBlockquotePrefix(line)
		trimmed := strings.TrimSpace(stripped)
		if inFence && bqDepth < fenceBQDepth {
			inFence = false
			blocks = append(blocks, fencedBlock{
				lang:          lang,
				body:          buf.String(),
				precedingText: proseBuf.String(),
			})
			lang = ""
			fenceBQDepth = 0
			proseBuf.Reset()
			prevWasBlank = false
		}
		if !inFence {
			if m := fencedCodeHeaderRE.FindStringSubmatch(trimmed); m != nil {
				inFence = true
				fenceBQDepth = bqDepth
				lang = strings.ToLower(m[1])
				buf.Reset()
				continue
			}
			if trimmed == "" {
				prevWasBlank = true
				continue
			}
			if strings.HasPrefix(trimmed, "---") {
				proseBuf.Reset()
				prevWasBlank = false
				continue
			}
			if prevWasBlank {
				proseBuf.Reset()
				prevWasBlank = false
			}
			proseBuf.WriteString(line)
			proseBuf.WriteByte('\n')
			continue
		}
		if trimmed == "```" && bqDepth == fenceBQDepth {
			inFence = false
			fenceBQDepth = 0
			blocks = append(blocks, fencedBlock{
				lang:          lang,
				body:          buf.String(),
				precedingText: proseBuf.String(),
			})
			lang = ""
			proseBuf.Reset()
			prevWasBlank = false
			continue
		}
		if fenceBQDepth > 0 {
			buf.WriteString(stripped)
		} else {
			buf.WriteString(line)
		}
		buf.WriteByte('\n')
	}
	return blocks
}

func stripFencedBlocks(doc string) string {
	var out strings.Builder
	inFence := false
	fenceBQDepth := 0
	for _, line := range docsLines(doc) {
		bqDepth, stripped := stripBlockquotePrefix(line)
		trimmed := strings.TrimSpace(stripped)
		if inFence && bqDepth < fenceBQDepth {
			inFence = false
			fenceBQDepth = 0
		}
		if !inFence {
			if fencedCodeHeaderRE.MatchString(trimmed) {
				inFence = true
				fenceBQDepth = bqDepth
				continue
			}
			out.WriteString(line)
			out.WriteByte('\n')
			continue
		}
		if trimmed == "```" && bqDepth == fenceBQDepth {
			inFence = false
			fenceBQDepth = 0
		}
	}
	return out.String()
}

// githubHeadingSlug computes the GitHub-flavored Markdown heading anchor for a
// heading's text, matching how GitHub renders links like #v0alpha2--v100.
func githubHeadingSlug(text string) string {
	lower := strings.ToLower(strings.TrimSpace(text))
	var b strings.Builder
	for _, r := range lower {
		switch {
		case unicode.IsLetter(r) || unicode.IsNumber(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

func collectMarkdownAnchors(doc string) map[string]bool {
	anchors := map[string]bool{}
	seenCounts := map[string]int{}
	inFence := false
	fenceBQDepth := 0
	for _, line := range docsLines(doc) {
		bqDepth, stripped := stripBlockquotePrefix(line)
		trimmed := strings.TrimSpace(stripped)
		if inFence && bqDepth < fenceBQDepth {
			inFence = false
			fenceBQDepth = 0
		}
		if !inFence && fencedCodeHeaderRE.MatchString(trimmed) {
			inFence = true
			fenceBQDepth = bqDepth
			continue
		}
		if inFence {
			if trimmed == "```" && bqDepth == fenceBQDepth {
				inFence = false
				fenceBQDepth = 0
			}
			continue
		}
		for _, m := range htmlAnchorIDRE.FindAllStringSubmatch(line, -1) {
			anchors[m[1]] = true
		}
		lineTrimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(lineTrimmed, "#") {
			continue
		}
		heading := strings.TrimLeft(lineTrimmed, "#")
		if heading == lineTrimmed || !strings.HasPrefix(heading, " ") {
			continue
		}
		heading = strings.TrimSpace(strings.TrimRight(heading, "#"))
		base := githubHeadingSlug(heading)
		if base == "" {
			continue
		}
		n := seenCounts[base]
		seenCounts[base] = n + 1
		if n == 0 {
			anchors[base] = true
		} else {
			anchors[fmt.Sprintf("%s-%d", base, n)] = true
		}
	}
	return anchors
}

func helmValuePathExists(values map[string]any, dotted string) bool {
	cur := any(values)
	for part := range strings.SplitSeq(dotted, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		next, exists := m[part]
		if !exists {
			return false
		}
		cur = next
	}
	return true
}

func decodeQuickstartBigQuerySection(section map[string]any) (*bigqueryexporter.Config, error) {
	cfg := bigqueryexporter.CreateDefaultConfig().(*bigqueryexporter.Config)
	if err := confmap.NewFromStringMap(section).Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("decoding bigquery config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating bigquery config: %w", err)
	}
	if err := confmap.Validate(cfg); err != nil {
		return nil, fmt.Errorf("validating collector config: %w", err)
	}
	return cfg, nil
}

// parseSmokeCommands splits a bash smoke block into its curl commands (with
// heredoc bodies) and logical backslash-joined bq query commands.
func parseSmokeCommands(body string) (curls []smokeCurlCmd, bqQueries []string) {
	lines := docsLines(body)
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		cmd := trimmed
		for strings.HasSuffix(cmd, `\`) && i+1 < len(lines) {
			cmd = strings.TrimSpace(strings.TrimSuffix(cmd, `\`)) + " " + strings.TrimSpace(lines[i+1])
			i++
		}
		var heredoc strings.Builder
		quotedHeredoc := false
		if hm := heredocStartRE.FindStringSubmatch(cmd); hm != nil {
			quotedHeredoc = hm[1] != "" || hm[3] != ""
			delim := hm[2]
			for i+1 < len(lines) {
				i++
				if strings.TrimSpace(lines[i]) == delim {
					break
				}
				heredoc.WriteString(lines[i])
				heredoc.WriteByte('\n')
			}
		}
		switch {
		case strings.HasPrefix(cmd, "curl "):
			curls = append(curls, smokeCurlCmd{command: cmd, body: heredoc.String(), quotedHeredoc: quotedHeredoc})
		case strings.HasPrefix(cmd, "bq query "):
			bqQueries = append(bqQueries, cmd)
		}
	}
	return curls, bqQueries
}

func normalizeShellVarRef(tok string) string {
	if strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}") {
		return "$" + tok[2:len(tok)-1]
	}
	return tok
}

func validateSmokeSection(block fencedBlock) []string {
	var problems []string
	if block.lang != "bash" && bashOnlySyntaxRE.MatchString(block.body) {
		problems = append(problems, fmt.Sprintf("smoke block uses Bash-only syntax and must be fenced as bash, not %q", block.lang))
	}
	if !otlpURLDefaultRE.MatchString(block.body) {
		problems = append(problems, `smoke block must define default OTLP_HTTP_URL="${OTLP_HTTP_URL:-http://localhost:4318}"`)
	}

	// Track top-level shell variable assignments so we can verify trace IDs are
	// independently generated (not aliased to each other).
	varAssigns := map[string]string{}
	for _, line := range docsLines(block.body) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, m := range shellVarAssignRE.FindAllStringSubmatch(trimmed, -1) {
			varAssigns[m[1]] = strings.TrimSpace(m[2])
		}
	}

	curls, bqQueries := parseSmokeCommands(block.body)

	var traceCurl, logCurl *smokeCurlCmd
	for i := range curls {
		c := &curls[i]
		if !otlpURLVarUsageRE.MatchString(c.command) {
			problems = append(problems, fmt.Sprintf("smoke curl command %d must target $OTLP_HTTP_URL rather than a hardcoded endpoint: %s", i+1, c.command))
		}
		if !curlDataBinaryRE.MatchString(c.command) {
			problems = append(problems, fmt.Sprintf("smoke curl command %d must pass --data-binary @- so curl POSTs the heredoc payload: %s", i+1, c.command))
		}
		if unguardedAuthArgsRE.MatchString(c.command) {
			problems = append(problems, fmt.Sprintf("smoke curl command %d uses unguarded \"${AUTH_ARGS[@]}\" which fails under set -u on older Bash; use ${AUTH_ARGS[@]+\"${AUTH_ARGS[@]}\"}", i+1))
		} else if !guardedAuthArgsRE.MatchString(c.command) && !strings.Contains(c.command, "Authorization: Bearer") {
			problems = append(problems, fmt.Sprintf("smoke curl command %d must pass double-quoted guarded ${AUTH_ARGS[@]+\"${AUTH_ARGS[@]}\"} or Authorization header: %s", i+1, c.command))
		}
		if c.quotedHeredoc {
			problems = append(problems, fmt.Sprintf("smoke curl command %d uses a quoted heredoc delimiter, which disables $SPAN_TRACE_ID/$LOG_TRACE_ID/$NOW expansion", i+1))
		}
		if strings.TrimSpace(c.body) != "" {
			substituted := shellVarTokenRE.ReplaceAllString(c.body, "0123456789abcdef")
			var js map[string]any
			if err := json.Unmarshal([]byte(substituted), &js); err != nil {
				problems = append(problems, fmt.Sprintf("smoke curl command %d heredoc body is not valid JSON: %v", i+1, err))
			}
		}
		if strings.Contains(c.command, "/v1/traces") {
			traceCurl = c
		}
		if strings.Contains(c.command, "/v1/logs") {
			logCurl = c
		}
	}
	if traceCurl == nil {
		problems = append(problems, "smoke block missing curl POST to $OTLP_HTTP_URL/v1/traces")
	}
	if logCurl == nil {
		problems = append(problems, "smoke block missing curl POST to $OTLP_HTTP_URL/v1/logs")
	}

	var tracePostVar, logPostVar string
	var spanPostSpanVar, logPostSpanVar string
	if traceCurl != nil {
		if m := jsonTraceIDVarRE.FindStringSubmatch(traceCurl.body); m != nil {
			tracePostVar = m[1]
		} else {
			problems = append(problems, "smoke /v1/traces payload missing shell variable for traceId")
		}
		if m := jsonSpanIDVarRE.FindStringSubmatch(traceCurl.body); m != nil {
			spanPostSpanVar = m[1]
		} else {
			problems = append(problems, "smoke /v1/traces payload missing shell variable for spanId")
		}
	}
	if logCurl != nil {
		if m := jsonTraceIDVarRE.FindStringSubmatch(logCurl.body); m != nil {
			logPostVar = m[1]
		} else {
			problems = append(problems, "smoke /v1/logs payload missing shell variable for traceId")
		}
		if m := jsonSpanIDVarRE.FindStringSubmatch(logCurl.body); m != nil {
			logPostSpanVar = m[1]
		} else {
			problems = append(problems, "smoke /v1/logs payload missing shell variable for spanId")
		}
	}
	checkDistinctGenerated := func(kind, spanVar, logVar string) {
		if spanVar == "" || logVar == "" {
			return
		}
		if spanVar == logVar {
			problems = append(problems, fmt.Sprintf("smoke /v1/traces and /v1/logs payloads reuse the same %s variable %s; use distinct IDs so Track A cannot mask a broken log query", kind, spanVar))
			return
		}
		spanVarName := strings.TrimPrefix(spanVar, "$")
		logVarName := strings.TrimPrefix(logVar, "$")
		spanExpr := varAssigns[spanVarName]
		logExpr := varAssigns[logVarName]
		if !strings.Contains(spanExpr, "openssl rand") || !strings.Contains(logExpr, "openssl rand") ||
			strings.Contains(spanExpr, logVarName) || strings.Contains(logExpr, spanVarName) {
			problems = append(problems, fmt.Sprintf("smoke %s and %s must each be independently generated (got %s=%q, %s=%q)", spanVarName, logVarName, spanVarName, spanExpr, logVarName, logExpr))
		}
	}
	checkDistinctGenerated("traceId", tracePostVar, logPostVar)
	checkDistinctGenerated("spanId", spanPostSpanVar, logPostSpanVar)

	var spanQueryCount, logQueryCount int
	var spanQueryTraceVar, logQueryTraceVar string
	var spanQuerySpanVar, logQuerySpanVar string
	for _, q := range bqQueries {
		hasSpans := strings.Contains(q, "otel_spans_dedup")
		hasLogs := strings.Contains(q, "otel_logs_dedup")
		if hasSpans {
			spanQueryCount++
			if !sqlStartTimeColRE.MatchString(q) || !strings.Contains(q, "CURRENT_TIMESTAMP()") {
				problems = append(problems, "smoke otel_spans_dedup query must include a start_time partition filter window around CURRENT_TIMESTAMP()")
			}
			if !sqlTraceIDPredRE.MatchString(q) || !sqlSpanIDPredRE.MatchString(q) {
				problems = append(problems, "smoke otel_spans_dedup SQL must filter on trace_id=@trace_id and span_id=@span_id")
			}
			if m := bqTraceIDParamRE.FindStringSubmatch(q); m != nil {
				spanQueryTraceVar = normalizeShellVarRef(m[1])
			} else {
				problems = append(problems, "smoke otel_spans_dedup bq query must pass a default or STRING --parameter for trace_id")
			}
			if m := bqSpanIDParamRE.FindStringSubmatch(q); m != nil {
				spanQuerySpanVar = normalizeShellVarRef(m[1])
			} else {
				problems = append(problems, "smoke otel_spans_dedup bq query must pass a default or STRING --parameter for span_id")
			}
		}
		if hasLogs {
			logQueryCount++
			if !sqlTimestampColRE.MatchString(q) || !strings.Contains(q, "CURRENT_TIMESTAMP()") {
				problems = append(problems, "smoke otel_logs_dedup query must include a timestamp partition filter window around CURRENT_TIMESTAMP()")
			}
			if !sqlTraceIDPredRE.MatchString(q) || !sqlSpanIDPredRE.MatchString(q) {
				problems = append(problems, "smoke otel_logs_dedup SQL must filter on trace_id=@trace_id and span_id=@span_id")
			}
			if m := bqTraceIDParamRE.FindStringSubmatch(q); m != nil {
				logQueryTraceVar = normalizeShellVarRef(m[1])
			} else {
				problems = append(problems, "smoke otel_logs_dedup bq query must pass a default or STRING --parameter for trace_id")
			}
			if m := bqSpanIDParamRE.FindStringSubmatch(q); m != nil {
				logQuerySpanVar = normalizeShellVarRef(m[1])
			} else {
				problems = append(problems, "smoke otel_logs_dedup bq query must pass a default or STRING --parameter for span_id")
			}
		}
	}
	if spanQueryCount != 1 {
		problems = append(problems, fmt.Sprintf("smoke block has %d bq query commands targeting otel_spans_dedup, want 1", spanQueryCount))
	}
	if logQueryCount != 1 {
		problems = append(problems, fmt.Sprintf("smoke block has %d bq query commands targeting otel_logs_dedup, want 1", logQueryCount))
	}
	if spanQueryTraceVar != "" && logQueryTraceVar != "" && spanQueryTraceVar == logQueryTraceVar {
		problems = append(problems, fmt.Sprintf("smoke span and log bq queries reuse the same trace_id parameter %s", spanQueryTraceVar))
	}
	if spanQuerySpanVar != "" && logQuerySpanVar != "" && spanQuerySpanVar == logQuerySpanVar {
		problems = append(problems, fmt.Sprintf("smoke span and log bq queries reuse the same span_id parameter %s", spanQuerySpanVar))
	}
	if tracePostVar != "" && spanQueryTraceVar != "" && tracePostVar != spanQueryTraceVar {
		problems = append(problems, fmt.Sprintf("smoke /v1/traces uses %s but otel_spans_dedup queries %s", tracePostVar, spanQueryTraceVar))
	}
	if spanPostSpanVar != "" && spanQuerySpanVar != "" && spanPostSpanVar != spanQuerySpanVar {
		problems = append(problems, fmt.Sprintf("smoke /v1/traces uses %s but otel_spans_dedup queries span_id %s", spanPostSpanVar, spanQuerySpanVar))
	}
	if logPostVar != "" && logQueryTraceVar != "" && logPostVar != logQueryTraceVar {
		problems = append(problems, fmt.Sprintf("smoke /v1/logs uses %s but otel_logs_dedup queries %s", logPostVar, logQueryTraceVar))
	}
	if logPostSpanVar != "" && logQuerySpanVar != "" && logPostSpanVar != logQuerySpanVar {
		problems = append(problems, fmt.Sprintf("smoke /v1/logs uses %s but otel_logs_dedup queries span_id %s", logPostSpanVar, logQuerySpanVar))
	}

	if !strings.Contains(block.precedingText, "kubectl port-forward") {
		problems = append(problems, "smoke section missing kubectl port-forward guidance for Helm/GKE")
	}
	if !gcloudRunProxyCmdRE.MatchString(block.precedingText) {
		problems = append(problems, "smoke section missing gcloud run services proxy --port=4318 command for Cloud Run")
	}
	if !strings.Contains(block.precedingText, "run.services.get") && !strings.Contains(block.precedingText, "roles/run.viewer") {
		problems = append(problems, "smoke section must note Cloud Run proxy requires run.services.get (e.g. roles/run.viewer)")
	}
	if !strings.Contains(block.precedingText, "gcloud auth print-identity-token") || (!strings.Contains(block.precedingText, "roles/run.invoker") && !strings.Contains(block.precedingText, "run.routes.invoke")) {
		problems = append(problems, "smoke section missing Cloud Run caller ID token and invoker permission guidance")
	}
	if !strings.Contains(block.precedingText, "Track B") || !strings.Contains(block.precedingText, "logs-only") {
		problems = append(problems, "smoke section missing Track B logs-only skip guidance")
	} else if !standaloneLogsOnlyScopeRE.MatchString(block.precedingText) {
		problems = append(problems, "smoke section must scope Track B logs-only skip guidance to the standalone/Docker Compose config rather than Helm")
	}
	if smokeCommentTellsHelmToSkipTraces(block.body) {
		problems = append(problems, "smoke block comments must not tell Helm users to skip /v1/traces or otel_spans_dedup")
	}
	// Also verify smoke prose does not tell Helm users to skip traces/spans
	// regardless of whether Helm appears before or after "skip"/"omit".
	if textTellsHelmToSkipTraces(block.precedingText) {
		problems = append(problems, "smoke prose must not tell Helm users to skip /v1/traces or otel_spans_dedup")
	}

	return problems
}

// splitProseSentences splits prose on newlines and sentence-ending `. ` while
// preserving dots inside filenames (e.g. `values-high-volume-logs.yaml`) and
// dotted config keys (e.g. `bigquery.autoCreateTables`).
func splitProseSentences(text string) []string {
	var out []string
	for _, line := range docsLines(text) {
		start := 0
		for i := 0; i < len(line); i++ {
			if line[i] == '.' && (i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t') {
				if seg := strings.TrimSpace(line[start : i+1]); seg != "" {
					out = append(out, seg)
				}
				start = i + 1
			}
		}
		if seg := strings.TrimSpace(line[start:]); seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// joinWrappedTextParagraphs joins contiguous wrapped prose lines (or contiguous
// `#`-prefixed shell comment lines) into logical paragraphs so multi-line
// instructions are evaluated as a single sentence rather than line-by-line.
func joinWrappedTextParagraphs(text string) []string {
	var paragraphs []string
	var cur []string
	curIsComment := false
	flush := func() {
		if len(cur) > 0 {
			paragraphs = append(paragraphs, strings.Join(cur, " "))
			cur = nil
		}
	}
	for _, raw := range docsLines(text) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			flush()
			continue
		}
		isComment := strings.HasPrefix(trimmed, "#")
		if isComment {
			content := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
			if len(cur) > 0 && !curIsComment {
				flush()
			}
			curIsComment = true
			if content == "" {
				flush()
				continue
			}
			cur = append(cur, content)
			continue
		}
		// Non-comment shell command lines in a bash/sh block break comment paragraphs.
		if len(cur) > 0 && curIsComment {
			flush()
		}
		curIsComment = false
		cur = append(cur, trimmed)
	}
	flush()
	return paragraphs
}

// hasNegativeThreeSignals reports whether cl negates or narrows Helm's
// three-signal coverage (e.g. "renders logs only, not traces and metrics" or
// "Helm does not wire all three pipelines"), while ignoring negated-exclusion
// cautions such as "do not skip traces on Helm" or "does not drop metrics".
func hasNegativeThreeSignals(cl string) bool {
	cleaned := negatedExclusionVerbRE.ReplaceAllString(cl, " ")
	return negativeThreeSignalsRE.MatchString(cleaned)
}

// textMentionsHelmThreeSignals reports whether any sentence/clause in text
// affirmatively explains that Helm wires all three signals (`traces`, `logs`,
// `metrics` in any order, or "all three ... pipelines/tables"), rejecting
// negative/exclusion phrasing such as "renders logs only, not traces and metrics"
// or "Helm does not wire all three pipelines".
func textMentionsHelmThreeSignals(text string) bool {
	matchesAffirmative := func(cl string) bool {
		if !helmOrGKETargetRE.MatchString(cl) || hasNegativeThreeSignals(cl) {
			return false
		}
		if allThreeSignalsRE.MatchString(cl) {
			return true
		}
		return wordTracesRE.MatchString(cl) && wordLogsRE.MatchString(cl) && wordMetricsRE.MatchString(cl)
	}
	for _, para := range joinWrappedTextParagraphs(text) {
		for _, sent := range splitProseSentences(para) {
			if !helmOrGKETargetRE.MatchString(sent) {
				continue
			}
			for _, semi := range strings.Split(sent, ";") {
				// Evaluate parenthetical clauses independently so a valid
				// parenthetical caveat like `(Helm always wires traces, logs,
				// and metrics)` is not masked by `logs-only` in the outer clause.
				for _, p := range parentheticalRE.FindAllString(semi, -1) {
					if matchesAffirmative(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")")) {
						return true
					}
				}
				// Evaluate any clause before `—` (and the full clause) so a
				// later `so logs-only ...` tail does not mask a valid Helm
				// three-signal statement before the em-dash.
				if left, right, hasDash := strings.Cut(semi, "—"); hasDash {
					if matchesAffirmative(left) || matchesAffirmative(right) {
						return true
					}
				}
				if matchesAffirmative(semi) {
					return true
				}
			}
		}
	}
	return false
}

// hasAffirmativeSkip reports whether clause contains an affirmative (non-negated)
// `skip` or `omit` directive targeting trace/validation/smoke/POST/signal checks
// (or an intransitive `skip on ...` header comment with no explicit non-trace
// object), ignoring cautions such as `never skip` / `do not skip` and unrelated
// setup objects such as `skip the port-forward if the endpoint is already reachable`.
func hasAffirmativeSkip(clause string) bool {
	for _, loc := range skipVerbRE.FindAllStringIndex(clause, -1) {
		prefix := clause[:loc[0]]
		if negationBeforeVerbRE.MatchString(prefix) {
			continue
		}
		verb := clause[loc[0]:loc[1]]
		after := clause[loc[1]:]
		if skipPassiveVerbRE.MatchString(verb) {
			// Passive voice (`the trace POST should be skipped` / `the port-forward
			// can be skipped`) places the target in prefix rather than after.
			if skipSetupOnlyTargetRE.MatchString(prefix) && !skipExplicitSignalTargetRE.MatchString(prefix) {
				continue
			}
			if skipTraceTargetRE.MatchString(prefix) || skipIntransitiveAfterRE.MatchString(after) {
				return true
			}
		}
		if skipIntransitiveAfterRE.MatchString(after) {
			return true
		}
		obj := after
		if stop := skipObjectStopRE.FindStringIndex(after); stop != nil {
			obj = after[:stop[0]]
		}
		if skipSetupOnlyTargetRE.MatchString(obj) && !skipExplicitSignalTargetRE.MatchString(obj) {
			continue
		}
		if skipTraceTargetRE.MatchString(obj) {
			return true
		}
	}
	// Also catch negated send/post/run/query directives (`do not send the trace
	// POST`, `don't post /v1/traces`, `avoid sending spans`, `do not run the
	// otel_spans_dedup query`), while ignoring setup-only targets (`do not run
	// port-forward`), `-signals=logs` cautions (`do not run ... -signals=logs`),
	// and wrong-port/wrong-protocol cautions (`do not send the HTTP trace POST
	// to the gRPC port` / `to port 4317` / `over gRPC`).
	isNegatedSendWrongDestOnly := func(s string) bool {
		return negatedSendWrongDestRE.MatchString(s) && !negatedSendValidDestRE.MatchString(s)
	}
	for _, loc := range negatedSendVerbRE.FindAllStringIndex(clause, -1) {
		if negationBeforeVerbRE.MatchString(clause[:loc[0]]) {
			continue
		}
		after := clause[loc[1]:]
		obj := after
		if stop := skipObjectStopRE.FindStringIndex(after); stop != nil {
			obj = after[:stop[0]]
		}
		if signalsLogsFlagRE.MatchString(obj) || isNegatedSendWrongDestOnly(obj) {
			continue
		}
		if skipSetupOnlyTargetRE.MatchString(obj) && !skipExplicitSignalTargetRE.MatchString(obj) {
			continue
		}
		if skipTraceTargetRE.MatchString(obj) {
			return true
		}
	}
	for _, loc := range negatedSendPassiveRE.FindAllStringIndex(clause, -1) {
		prefix := clause[:loc[0]]
		after := clause[loc[1]:]
		if stop := skipObjectStopRE.FindStringIndex(after); stop != nil {
			after = after[:stop[0]]
		}
		if signalsLogsFlagRE.MatchString(prefix) || isNegatedSendWrongDestOnly(after) {
			continue
		}
		if skipSetupOnlyTargetRE.MatchString(prefix) && !skipExplicitSignalTargetRE.MatchString(prefix) {
			continue
		}
		if skipTraceTargetRE.MatchString(prefix) {
			return true
		}
	}
	for _, loc := range negatedSubjectPassiveRE.FindAllStringIndex(clause, -1) {
		after := clause[loc[1]:]
		if stop := skipObjectStopRE.FindStringIndex(after); stop != nil {
			after = after[:stop[0]]
		}
		if isNegatedSendWrongDestOnly(after) {
			continue
		}
		return true
	}
	return false
}

// stripSafeComparisonPreamble removes a clause-initial comparison preamble
// (`Unlike standalone Compose, ...` / `Compared to ..., ...` / `As opposed to ..., ...`)
// only when the matched preamble itself does not contain a skip directive or
// `-signals=logs` / anaphoric flag directive (so comma-less forms such as
// `Unlike Track A you must skip /v1/traces on Helm, and query logs` stay intact).
func stripSafeComparisonPreamble(s string) string {
	loc := comparisonPreambleRE.FindStringIndex(s)
	if loc == nil {
		return s
	}
	preamble := s[loc[0]:loc[1]]
	if signalsLogsFlagRE.MatchString(preamble) || signalsAnaphoricUseRE.MatchString(preamble) || hasAffirmativeSkip(preamble) {
		return s
	}
	return s[loc[1]:]
}

// hasAffirmativeAllDeployments reports whether s affirmatively scopes to all
// deployments / every track / both tracks (ignoring negated universal phrases
// such as `not for all deployments`, `Not all deployments`, or `Do not use this
// across all deployments`).
func hasAffirmativeAllDeployments(s string) bool {
	cleaned := negatedAllDeploymentsRE.ReplaceAllString(s, " ")
	return allDeploymentsScopeRE.MatchString(cleaned)
}

// activeHelmSubjectAfterClause updates whether Helm is the active deployment
// subject across consecutive `;` clauses or sentences within a paragraph,
// ignoring benign parenthetical three-signal caveats and comparison preambles
// (`Unlike standalone Compose, ...`), treating `all deployments` / `both tracks`
// as including Helm, and clearing the Helm subject only when a clause switches
// explicitly to standalone/Compose, Cloud Run, or a negated Helm target.
func activeHelmSubjectAfterClause(clause string, prevHelm bool) bool {
	cleaned := parentheticalRE.ReplaceAllStringFunc(clause, func(p string) string {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
		if textMentionsHelmThreeSignals(inner) && !signalsLogsFlagRE.MatchString(inner) && !hasAffirmativeSkip(inner) {
			return " "
		}
		return p
	})
	cleaned = stripSafeComparisonPreamble(cleaned)
	hasNegatedHelm := notForHelmRE.MatchString(cleaned)
	hasAllDeployments := hasAffirmativeAllDeployments(cleaned) && !hasNegatedHelm
	hasAffirmativeHelm := helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(cleaned, "")) || hasAllDeployments
	hasNonHelmTarget := nonHelmSkipTargetRE.MatchString(cleaned) || standaloneLogsOnlyScopeRE.MatchString(cleaned) ||
		cloudRunTargetRE.MatchString(cleaned)
	if hasAllDeployments {
		return true
	}
	if hasAffirmativeHelm && !hasNonHelmTarget {
		return true
	}
	if hasNonHelmTarget || hasNegatedHelm {
		return false
	}
	return prevHelm
}

// isAnaphoricSignalsUseNegated reports whether cl negates anaphoric use of
// `-signals=logs` (e.g. `do not use it`, `omit it`, `skip this flag`), while
// treating double negatives (`do not omit it`, `never skip this flag`) as
// non-negated (affirmative).
func isAnaphoricSignalsUseNegated(cl string) bool {
	if signalsNegatedUseItRE.MatchString(cl) {
		return true
	}
	for _, loc := range signalsOmitUseItRE.FindAllStringIndex(cl, -1) {
		if !negationBeforeVerbRE.MatchString(cl[:loc[0]]) {
			return true
		}
	}
	return false
}

// hasAffirmativeAnaphoricSignalsUse reports whether cl affirmatively instructs
// using the earlier `-signals=logs` flag (either directly via `use it`/`also use
// this flag` or via a double negative such as `do not omit it`/`never skip this flag`).
func hasAffirmativeAnaphoricSignalsUse(cl string) bool {
	if signalsAnaphoricUseRE.MatchString(cl) {
		return true
	}
	for _, loc := range signalsOmitUseItRE.FindAllStringIndex(cl, -1) {
		if negationBeforeVerbRE.MatchString(cl[:loc[0]]) {
			return true
		}
	}
	return false
}

// anaphoricSignalsClauseTargetsHelm reports whether cl contains an affirmative
// anaphoric reference (`use this flag`, `use it`, `also pass`, or double
// negatives such as `do not omit it` / `never skip this flag`) targeting Helm
// (or all deployments, or inheriting an active Helm subject), evaluating each
// `;` and contrastive subclause independently so a negated Helm subclause
// (`do not use this flag on Helm, while standalone Compose requires it`) does
// not false-positive while `do not use this flag on Track A, but use it on Helm`
// is caught.
func anaphoricSignalsClauseTargetsHelm(cl string, inheritedHelm bool) bool {
	activeHelm := inheritedHelm
	for _, semiPart := range strings.Split(cl, ";") {
		for _, sub := range splitContrastiveSubclauses(semiPart) {
			subClean := stripSafeComparisonPreamble(sub)
			if isAnaphoricSignalsUseNegated(subClean) || signalsDoesNotApplyHelmRE.MatchString(subClean) {
				activeHelm = activeHelmSubjectAfterClause(subClean, activeHelm)
				continue
			}
			if hasAffirmativeAnaphoricSignalsUse(subClean) {
				subNegatedHelm := notForHelmRE.MatchString(subClean)
				subHasHelm := helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(subClean, "")) ||
					(hasAffirmativeAllDeployments(subClean) && !subNegatedHelm)
				subHasNonHelm := nonHelmSkipTargetRE.MatchString(subClean) || standaloneLogsOnlyScopeRE.MatchString(subClean) ||
					cloudRunTargetRE.MatchString(subClean)
				if subHasHelm || (activeHelm && !subHasNonHelm && !subNegatedHelm) {
					return true
				}
			}
			activeHelm = activeHelmSubjectAfterClause(subClean, activeHelm)
		}
	}
	return false
}

// splitContrastiveSubclauses splits part on contrastive conjunctions (`but`,
// `however`, `whereas`, `while`) into ordered clauses.
func splitContrastiveSubclauses(part string) []string {
	var out []string
	cur := part
	for {
		loc := contrastConjSplitRE.FindStringIndex(cur)
		if loc == nil {
			if s := strings.TrimSpace(cur); s != "" {
				out = append(out, s)
			}
			return out
		}
		if l := strings.TrimSpace(cur[:loc[0]]); l != "" {
			out = append(out, l)
		}
		cur = cur[loc[1]:]
	}
}

// clauseTellsHelmToSkipTracesWithSubject checks a single sentence/clause (optionally
// inheriting an active Helm deployment subject from earlier sentences in the
// same paragraph) and reports whether Helm and an affirmative `skip`/`omit`
// apply to the same target regardless of word order. It also catches:
//   - parenthetical skips inheriting an outer or active Helm subject (`# Track A & Helm Track B (skip /v1/traces):`),
//   - target-only parentheticals scoping an outer unscoped skip to Helm (`Skip the trace POST (Helm Track B only).`), and
//   - cross-clause/cross-sentence subject carry (`Helm Track B is logs-only. Skip the trace POST.`),
//
// while allowing negated cautions, standalone/Compose-scoped parentheticals,
// and contrastive clauses (`Run the trace POST on Helm, but skip it on standalone Compose`).
func clauseTellsHelmToSkipTracesWithSubject(sent string, inheritedHelm bool) (bool, bool) {
	outer := strings.TrimSpace(parentheticalRE.ReplaceAllString(sent, " "))
	outerHasUnscopedSkip := false
	activeHelm := inheritedHelm
	for _, semiPart := range strings.Split(outer, ";") {
		left, right, hasDash := strings.Cut(semiPart, "—")
		if !hasDash {
			left, right, hasDash = strings.Cut(semiPart, " -- ")
		}
		if hasDash && textMentionsHelmThreeSignals(left) {
			if nonHelmSkipTargetRE.MatchString(right) || standaloneLogsOnlyScopeRE.MatchString(right) || notForHelmRE.MatchString(right) {
				semiPart = right
			} else {
				activeHelm = activeHelmSubjectAfterClause(left, activeHelm)
				semiPart = right
			}
		}
		for _, part := range splitContrastiveSubclauses(semiPart) {
			partClean := stripSafeComparisonPreamble(part)
			partNegatedHelm := notForHelmRE.MatchString(partClean)
			affirmativeHelmText := notForHelmRE.ReplaceAllString(partClean, "")
			partHasHelm := helmOrGKETargetRE.MatchString(affirmativeHelmText) || (hasAffirmativeAllDeployments(partClean) && !partNegatedHelm)
			partHasNonHelm := nonHelmSkipTargetRE.MatchString(partClean) || standaloneLogsOnlyScopeRE.MatchString(partClean) ||
				cloudRunTargetRE.MatchString(partClean)
			if hasAffirmativeSkip(partClean) {
				if partHasHelm {
					return true, activeHelm
				}
				if activeHelm && !partHasNonHelm && !partNegatedHelm {
					return true, activeHelm
				}
				if !partHasNonHelm && !partNegatedHelm {
					outerHasUnscopedSkip = true
				}
			}
			activeHelm = activeHelmSubjectAfterClause(part, activeHelm)
		}
	}
	outerClean := stripSafeComparisonPreamble(outer)
	outerHasHelm := helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(outerClean, "")) ||
		(hasAffirmativeAllDeployments(outerClean) && !notForHelmRE.MatchString(outerClean))
	for _, p := range parentheticalRE.FindAllString(sent, -1) {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
		if textMentionsHelmThreeSignals(inner) && !hasAffirmativeSkip(inner) {
			continue
		}
		for _, semiPart := range strings.Split(inner, ";") {
			left, right, hasDash := strings.Cut(semiPart, "—")
			if !hasDash {
				left, right, hasDash = strings.Cut(semiPart, " -- ")
			}
			if hasDash && textMentionsHelmThreeSignals(left) {
				if nonHelmSkipTargetRE.MatchString(right) || standaloneLogsOnlyScopeRE.MatchString(right) || notForHelmRE.MatchString(right) {
					semiPart = right
				} else {
					activeHelm = activeHelmSubjectAfterClause(left, activeHelm)
					semiPart = right
				}
			}
			for _, part := range splitContrastiveSubclauses(semiPart) {
				partClean := stripSafeComparisonPreamble(part)
				if hasAffirmativeSkip(partClean) {
					partNegatedHelm := notForHelmRE.MatchString(partClean)
					affirmativeHelm := notForHelmRE.ReplaceAllString(partClean, "")
					if helmOrGKETargetRE.MatchString(affirmativeHelm) || (hasAffirmativeAllDeployments(partClean) && !partNegatedHelm) {
						return true, activeHelm
					}
					if (outerHasHelm || activeHelm) && !nonHelmSkipTargetRE.MatchString(partClean) && !partNegatedHelm {
						return true, activeHelm
					}
					continue
				}
				if outerHasUnscopedSkip {
					affirmativeHelm := notForHelmRE.ReplaceAllString(partClean, "")
					if (helmOrGKETargetRE.MatchString(affirmativeHelm) || hasAffirmativeAllDeployments(partClean)) && !negatedTargetRE.MatchString(partClean) {
						return true, activeHelm
					}
				}
			}
		}
	}
	return false, activeHelm
}

// textTellsHelmToSkipTraces reports whether any sentence in prose tells Helm
// users to skip traces/spans (independent of whether Helm precedes or follows
// `skip`/`omit`, carrying Helm subject across sentences/semicolons within a
// paragraph until a new explicit deployment target appears, while allowing
// negated cautions and standalone-scoped contrast clauses).
func textTellsHelmToSkipTraces(text string) bool {
	for _, para := range joinWrappedTextParagraphs(text) {
		activeHelm := false
		for _, sent := range splitProseSentences(para) {
			tellsSkip, nextHelm := clauseTellsHelmToSkipTracesWithSubject(sent, activeHelm)
			if tellsSkip {
				return true
			}
			activeHelm = nextHelm
		}
	}
	return false
}

// splitSignalsLogsSubclauses splits a sentence into independent `-signals=logs`
// / `-signals logs` subclauses on `;`, `—` (when left is a Helm three-signal
// caveat or both sides mention `-signals logs`), and coordinating conjunctions
// (`, but`, `, and`, `but`, `however`, `whereas`, `while`):
//   - when BOTH sides contain a `-signals` logs flag, both are queued independently
//     so an earlier negation (`Do not use -signals=logs for Track A, but do use
//     -signals=logs for Helm Track B`) never masks a later affirmative one;
//   - when left has `-signals=logs` and right mentions `Helm`, left is evaluated
//     standalone and right is also queued if it affirmatively continues
//     `-signals=logs` onto Helm (e.g. `but use it on Helm Track B`);
//   - when left mentions `Helm` and right has `-signals=logs`, left is dropped
//     only if left is a Helm three-signal caveat, mentions Helm only under
//     negation (`not for Helm`), or contrasts Helm (`but`/`however`/`whereas`/
//     `while`) with a non-Helm-scoped `-signals=logs` clause — never across
//     `, and` with an unscoped directive (`Use Helm Track B, and pass -signals=logs`).
func splitSignalsLogsSubclauses(sent string) []string {
	var out []string
	for _, semi := range strings.Split(sent, ";") {
		if !signalsLogsFlagRE.MatchString(semi) {
			continue
		}
		queue := []string{semi}
		for len(queue) > 0 {
			cl := queue[0]
			queue = queue[1:]
			left, right, hasDash := strings.Cut(cl, "—")
			if hasDash {
				switch {
				case textMentionsHelmThreeSignals(left) && signalsLogsFlagRE.MatchString(right) && (nonHelmSkipTargetRE.MatchString(right) || standaloneLogsOnlyScopeRE.MatchString(right) || helmOrGKETargetRE.MatchString(right)):
					queue = append(queue, right)
					continue
				case signalsLogsFlagRE.MatchString(left) && signalsLogsFlagRE.MatchString(right):
					queue = append(queue, left, right)
					continue
				}
			}
			splitOnConj := false
			for _, loc := range signalsConjSplitRE.FindAllStringIndex(cl, -1) {
				l := strings.TrimSpace(cl[:loc[0]])
				conj := strings.ToLower(cl[loc[0]:loc[1]])
				r := strings.TrimSpace(cl[loc[1]:])
				isContrastive := !strings.Contains(conj, "and")
				switch {
				case signalsLogsFlagRE.MatchString(l) && signalsLogsFlagRE.MatchString(r):
					queue = append(queue, l, r)
					splitOnConj = true
				case signalsLogsFlagRE.MatchString(l) && helmOrGKETargetRE.MatchString(r):
					queue = append(queue, l)
					// Carry r forward when it affirmatively continues `-signals=logs`
					// onto Helm/GKE (e.g. "but use it on Helm Track B") rather than
					// stating a three-signal caveat, a negation, or an unrelated flag.
					if !textMentionsHelmThreeSignals(r) && !signalsDoesNotApplyHelmRE.MatchString(r) && !signalsOtherFlagRE.MatchString(r) && !isAnaphoricSignalsUseNegated(r) {
						queue = append(queue, r)
					}
					splitOnConj = true
				case helmOrGKETargetRE.MatchString(l) && signalsLogsFlagRE.MatchString(r):
					helmOnlyNegatedInL := !helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(l, ""))
					rScopedNonHelm := nonHelmSkipTargetRE.MatchString(r) || standaloneLogsOnlyScopeRE.MatchString(r)
					// Only drop the Helm/GKE subject from l when l mentions Helm/GKE
					// solely under negation (`not for Helm` / `rather than GKE`), or
					// when r explicitly scopes `-signals=logs` to standalone/Compose
					// rather than inheriting Helm/GKE as its subject.
					if helmOnlyNegatedInL || (rScopedNonHelm && (textMentionsHelmThreeSignals(l) || isContrastive)) {
						queue = append(queue, r)
						splitOnConj = true
					}
				}
				if splitOnConj {
					break
				}
			}
			if splitOnConj {
				continue
			}
			out = append(out, cl)
		}
	}
	return out
}

// sectionRecommendsSignalsLogsForHelm reports whether a validation/Track B
// instruction recommends `-signals=logs` / `-signals logs` for Helm, joining
// wrapped multi-line comments/prose first, carrying the active deployment
// subject across sentences and `;` clauses within a paragraph until a new
// explicit deployment subject is named, splitting independent `;`, dual-`—`,
// and coordinated multi-occurrence subclauses, catching anaphoric parenthetical
// directives (`(also use this flag on Helm, which wires traces, logs, and metrics)`),
// and allowing negated cautions (`do not use -signals=logs for Helm`) and
// trailing exclusions (`, not Helm`, `rather than Helm`).
func sectionRecommendsSignalsLogsForHelm(text string) bool {
	for _, para := range joinWrappedTextParagraphs(text) {
		if !signalsLogsFlagRE.MatchString(para) {
			continue
		}
		// Evaluate parentheticals containing `-signals=logs` or anaphoric flag
		// directives (only once `-signals=logs` has already appeared earlier in
		// the paragraph) so a Helm recommendation inside parens is never stripped
		// as a benign three-signal caveat while an earlier parenthetical about a
		// different flag (e.g. `-checks=views (also use this flag on Helm)`) is
		// not misattributed to a later `-signals=logs` sentence.
		var strippedBuf strings.Builder
		lastIdx := 0
		for _, loc := range parentheticalRE.FindAllStringIndex(para, -1) {
			strippedBuf.WriteString(para[lastIdx:loc[0]])
			p := para[loc[0]:loc[1]]
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
			precedingHasSignalsLogs := signalsLogsFlagRE.MatchString(para[:loc[0]])
			var replacement string
			switch {
			case signalsLogsFlagRE.MatchString(inner):
				if sectionRecommendsSignalsLogsForHelm(inner) {
					return true
				}
				if helmOrGKETargetRE.MatchString(inner) || nonHelmSkipTargetRE.MatchString(inner) || standaloneLogsOnlyScopeRE.MatchString(inner) {
					replacement = ""
				} else {
					replacement = p
				}
			case precedingHasSignalsLogs && anaphoricSignalsClauseTargetsHelm(inner, false):
				return true
			case precedingHasSignalsLogs && (isAnaphoricSignalsUseNegated(inner) || signalsDoesNotApplyHelmRE.MatchString(inner)):
				replacement = ""
			case textMentionsHelmThreeSignals(inner):
				replacement = ""
			default:
				replacement = p
			}
			strippedBuf.WriteString(replacement)
			lastIdx = loc[1]
		}
		strippedBuf.WriteString(para[lastIdx:])
		stripped := strippedBuf.String()
		activeHelm := false
		sawSignalsLogs := false
		for _, sent := range splitProseSentences(stripped) {
			for _, semi := range strings.Split(sent, ";") {
				semi = strings.TrimSpace(semi)
				if semi == "" {
					continue
				}
				if !signalsLogsFlagRE.MatchString(semi) {
					if sawSignalsLogs && anaphoricSignalsClauseTargetsHelm(semi, activeHelm) {
						return true
					}
					activeHelm = activeHelmSubjectAfterClause(semi, activeHelm)
					continue
				}
				sawSignalsLogs = true
				for _, cl := range splitSignalsLogsSubclauses(semi) {
					if idx := strings.Index(strings.ToLower(cl), "so logs-only"); idx > 0 && textMentionsHelmThreeSignals(cl[:idx]) {
						tail := cl[idx:]
						if nonHelmSkipTargetRE.MatchString(tail) || standaloneLogsOnlyScopeRE.MatchString(tail) {
							cl = tail
						}
					}
					clClean := stripSafeComparisonPreamble(cl)
					// Strip negated Helm exclusion phrases (`not for/on/with Helm`,
					// `, not Helm`, `rather than Helm`, `instead of Helm`, `except Helm`,
					// `, unlike Helm`, `, compared to Helm`) before testing whether an
					// affirmative Helm mention remains.
					hasNegatedHelm := notForHelmRE.MatchString(clClean)
					affirmativeTarget := notForHelmRE.ReplaceAllString(clClean, "")
					clHasHelm := helmOrGKETargetRE.MatchString(affirmativeTarget) || (hasAffirmativeAllDeployments(clClean) && !hasNegatedHelm)
					clHasNonHelm := nonHelmSkipTargetRE.MatchString(clClean) || standaloneLogsOnlyScopeRE.MatchString(clClean) ||
						cloudRunTargetRE.MatchString(clClean)
					targetsHelm := clHasHelm || (activeHelm && !clHasNonHelm && !hasNegatedHelm)
					if targetsHelm && !isSignalsLogsNegated(clClean) {
						return true
					}
					activeHelm = activeHelmSubjectAfterClause(cl, activeHelm)
				}
			}
		}
	}
	return false
}

// isSignalsLogsNegated reports whether cl negates or advises omitting
// `-signals=logs` (including `do not pass`, `avoid`, `omit`, `skip`, `drop`,
// `leave out`, `remove`, `without`), while treating double negatives such as
// `do not omit -signals=logs`, `never skip -signals=logs`, or
// `do not run without -signals=logs` as affirmative.
func isSignalsLogsNegated(cl string) bool {
	if negatedSignalsLogsRE.MatchString(cl) {
		return true
	}
	for _, loc := range standaloneOmitSignalsLogsRE.FindAllStringIndex(cl, -1) {
		prefix := cl[:loc[0]]
		if negationBeforeVerbRE.MatchString(prefix) {
			continue
		}
		matched := strings.ToLower(cl[loc[0]:loc[1]])
		if strings.HasPrefix(matched, "without") && negationBeforeWithoutRE.MatchString(prefix) {
			continue
		}
		return true
	}
	return false
}

// sectionAffirmativelyShowsSignalsLogsForStandalone reports whether text
// contains at least one non-negated `-signals=logs` / `-signals logs`
// recommendation or command not affirmatively targeting Helm (so negating
// `-signals=logs` on standalone/Compose fails validation).
func sectionAffirmativelyShowsSignalsLogsForStandalone(text string) bool {
	for _, para := range joinWrappedTextParagraphs(text) {
		if !signalsLogsFlagRE.MatchString(para) {
			continue
		}
		stripped := parentheticalRE.ReplaceAllStringFunc(para, func(p string) string {
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(p, "("), ")"))
			if textMentionsHelmThreeSignals(inner) && !signalsLogsFlagRE.MatchString(inner) {
				return ""
			}
			return p
		})
		for _, sent := range splitProseSentences(stripped) {
			if !signalsLogsFlagRE.MatchString(sent) {
				continue
			}
			for _, cl := range splitSignalsLogsSubclauses(sent) {
				if idx := strings.Index(strings.ToLower(cl), "so logs-only"); idx > 0 && textMentionsHelmThreeSignals(cl[:idx]) {
					tail := cl[idx:]
					if nonHelmSkipTargetRE.MatchString(tail) || standaloneLogsOnlyScopeRE.MatchString(tail) {
						cl = tail
					}
				}
				if isSignalsLogsNegated(cl) {
					continue
				}
				affirmativeTarget := notForHelmRE.ReplaceAllString(cl, "")
				if helmOrGKETargetRE.MatchString(affirmativeTarget) && !nonHelmSkipTargetRE.MatchString(cl) && !standaloneLogsOnlyScopeRE.MatchString(cl) {
					continue
				}
				return true
			}
		}
	}
	return false
}

// stripShellParamExpansionDefaults collapses fallback-default parameter
// expansions (`${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:=default}`,
// `${VAR=default}`, `${VAR:?err}`, `${VAR?err}`) down to `$VAR` so default
// words inside `${...}` (such as `standalone` in `[ "${COLLECTOR_MODE:-standalone}" = gke ]`)
// are never misread as the branch's target mode keyword. Alternate-value and
// transforming expansions (`${VAR:+word}`, `${VAR+word}`, `${#VAR}`,
// `${VAR#...}`, `${VAR%...}`, `${VAR/...}`) do not evaluate to `$VAR` and are
// replaced with an opaque non-variable placeholder so guards fail safe.
func stripShellParamExpansionDefaults(cond string) string {
	var b strings.Builder
	b.Grow(len(cond))
	inOuterSingle := false
	outerEscaped := false
	for i := 0; i < len(cond); i++ {
		c := cond[i]
		if outerEscaped {
			b.WriteByte(c)
			outerEscaped = false
			continue
		}
		if inOuterSingle {
			if c == '\'' {
				inOuterSingle = false
			}
			b.WriteByte(c)
			continue
		}
		if c == '\\' {
			outerEscaped = true
			b.WriteByte(c)
			continue
		}
		if c == '\'' {
			inOuterSingle = true
			b.WriteByte(c)
			continue
		}
		if c == '$' && i+1 < len(cond) && cond[i+1] == '{' {
			// Scan matching '}' honoring nested braces, backslash escapes, and
			// quoted defaults such as `${COLLECTOR_MODE:-'}'}` or `${COLLECTOR_MODE:-\}}`.
			depth := 1
			j := i + 2
			inInnerSingle := false
			inInnerDouble := false
			innerEscaped := false
			for j < len(cond) && depth > 0 {
				ch := cond[j]
				if innerEscaped {
					innerEscaped = false
					j++
					continue
				}
				if inInnerSingle {
					if ch == '\'' {
						inInnerSingle = false
					}
					j++
					continue
				}
				if inInnerDouble {
					switch ch {
					case '\\':
						innerEscaped = true
					case '"':
						inInnerDouble = false
					}
					j++
					continue
				}
				switch ch {
				case '\\':
					innerEscaped = true
				case '\'':
					if strings.IndexByte(cond[j+1:], '\'') >= 0 {
						inInnerSingle = true
					}
				case '"':
					if strings.IndexByte(cond[j+1:], '"') >= 0 {
						inInnerDouble = true
					}
				case '{':
					depth++
				case '}':
					depth--
				}
				j++
			}
			if depth == 0 {
				inner := cond[i+2 : j-1]
				nameEnd := 0
				for nameEnd < len(inner) {
					ch := inner[nameEnd]
					if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9' && nameEnd > 0) || ch == '_' {
						nameEnd++
					} else {
						break
					}
				}
				if nameEnd > 0 {
					op := inner[nameEnd:]
					if op == "" ||
						strings.HasPrefix(op, ":-") || strings.HasPrefix(op, "-") ||
						strings.HasPrefix(op, ":=") || strings.HasPrefix(op, "=") ||
						strings.HasPrefix(op, ":?") || strings.HasPrefix(op, "?") {
						b.WriteByte('$')
						b.WriteString(inner[:nameEnd])
					} else {
						// Alternate-value (`:+`/`+`) and transforming expansions do not
						// evaluate to `$VAR`; emit an opaque non-variable token so
						// branch guards fail safe as Helm-reachable.
						b.WriteString("__OPAQUE_EXPANSION__")
					}
					i = j - 1
					continue
				}
				b.WriteString("__OPAQUE_EXPANSION__")
				i = j - 1
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func extractShellVarNameFromWord(w string) (string, bool) {
	if !strings.HasPrefix(w, "$") {
		return "", false
	}
	if strings.HasPrefix(w, "${") && strings.HasSuffix(w, "}") && len(w) > 3 {
		name := w[2 : len(w)-1]
		if name != "" && !strings.ContainsAny(name, "{}$/ \t:-+=?#%") {
			return name, true
		}
		return "", false
	}
	name := w[1:]
	if name == "" || strings.ContainsAny(name, "{}$/ \t") {
		return "", false
	}
	return name, true
}

func isDeploymentSelectorVar(varName string) bool {
	return varName != "" && deploymentSelectorVarRE.MatchString(varName) && !nonDeploymentSelectorVarRE.MatchString(varName)
}

func shellEqualityVarAndLiteral(lhs, rhs string) (varName, lit string, ok bool) {
	lhsName, lhsIsVar := extractShellVarNameFromWord(lhs)
	rhsName, rhsIsVar := extractShellVarNameFromWord(rhs)
	switch {
	case lhsIsVar && !rhsIsVar:
		return lhsName, rhs, true
	case rhsIsVar && !lhsIsVar:
		return rhsName, lhs, true
	default:
		return "", "", false
	}
}

type shellCondTrit uint8

const (
	tritUnknown shellCondTrit = iota
	tritTrue
	tritFalse
)

func tritNot(t shellCondTrit) shellCondTrit {
	switch t {
	case tritTrue:
		return tritFalse
	case tritFalse:
		return tritTrue
	default:
		return tritUnknown
	}
}

func tritAnd(a, b shellCondTrit) shellCondTrit {
	if a == tritFalse || b == tritFalse {
		return tritFalse
	}
	if a == tritTrue && b == tritTrue {
		return tritTrue
	}
	return tritUnknown
}

func tritOr(a, b shellCondTrit) shellCondTrit {
	if a == tritTrue || b == tritTrue {
		return tritTrue
	}
	if a == tritFalse && b == tritFalse {
		return tritFalse
	}
	return tritUnknown
}

// tokenizeDoubleBracketWords splits the interior of a Bash `[[ ... ]]` test
// into tokens, honoring single/double quotes and backslash escapes while
// separating unquoted `(`, `)`, `&&`, `||`, and unary `!` (preserving `!=`) so
// unspaced forms like `!($A == helm || $A == gke)` and `($A = standalone && $B = local)`
// parse identically to spaced forms.
func tokenizeDoubleBracketWords(inner string) []string {
	var words []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false
	flush := func() {
		if inToken {
			words = append(words, cur.String())
			cur.Reset()
			inToken = false
		}
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			inToken = true
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(inner) && (inner[i+1] == '"' || inner[i+1] == '\\' || inner[i+1] == '$' || inner[i+1] == '`') {
					escaped = true
				} else {
					cur.WriteByte(c)
				}
			case '"':
				inDouble = false
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
			inToken = true
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case ' ', '\t':
			flush()
		case '(', ')':
			flush()
			words = append(words, string(c))
		case '!':
			if !inToken && (i+1 >= len(inner) || inner[i+1] != '=') {
				words = append(words, "!")
				continue
			}
			cur.WriteByte(c)
			inToken = true
		case '&':
			if i+1 < len(inner) && inner[i+1] == '&' {
				flush()
				words = append(words, "&&")
				i++
				continue
			}
			cur.WriteByte(c)
			inToken = true
		case '|':
			if i+1 < len(inner) && inner[i+1] == '|' {
				flush()
				words = append(words, "||")
				i++
				continue
			}
			cur.WriteByte(c)
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	flush()
	return words
}

// evalShellCondBool evaluates a single `[ ... ]`, `[[ ... ]]`, or `test ...`
// boolean expression (including compound `-a`/`-o`, `&&`/`||`, `!`, and `( ... )`)
// under three-valued logic using evalAtom to score `$VAR = <lit>` atoms.
func evalShellCondBool(cond string, evalAtom func(varName, lit string) shellCondTrit) shellCondTrit {
	cleaned := stripShellParamExpansionDefaults(strings.TrimSpace(cond))
	if cleaned == "" {
		return tritUnknown
	}
	outerNeg := 0
	rem := cleaned
	for strings.HasPrefix(rem, "!") {
		after := rem[1:]
		if after == "" || (after[0] != ' ' && after[0] != '\t') {
			break
		}
		outerNeg++
		rem = strings.TrimLeft(after, " \t")
	}
	var words []string
	if strings.HasPrefix(rem, "[[") && len(rem) >= 4 && (rem[2] == ' ' || rem[2] == '\t') &&
		strings.HasSuffix(rem, "]]") && (rem[len(rem)-3] == ' ' || rem[len(rem)-3] == '\t' || rem[len(rem)-3] == ')') {
		words = tokenizeDoubleBracketWords(strings.TrimSpace(rem[2 : len(rem)-2]))
	} else {
		words = splitQuickstartShellWords(rem)
		if len(words) == 0 {
			return tritUnknown
		}
		switch words[0] {
		case "[":
			if words[len(words)-1] != "]" {
				return tritUnknown
			}
			words = words[1 : len(words)-1]
		case "[[":
			if words[len(words)-1] != "]]" {
				return tritUnknown
			}
			words = words[1 : len(words)-1]
		case "test":
			words = words[1:]
		default:
			return tritUnknown
		}
	}
	pos := 0
	var parseOr func() shellCondTrit
	var parseAnd func() shellCondTrit
	var parseNot func() shellCondTrit
	var parsePrimary func() shellCondTrit

	parseOr = func() shellCondTrit {
		left := parseAnd()
		for pos < len(words) && (words[pos] == "-o" || words[pos] == "||") {
			pos++
			right := parseAnd()
			left = tritOr(left, right)
		}
		return left
	}
	parseAnd = func() shellCondTrit {
		left := parseNot()
		for pos < len(words) && (words[pos] == "-a" || words[pos] == "&&") {
			pos++
			right := parseNot()
			left = tritAnd(left, right)
		}
		return left
	}
	parseNot = func() shellCondTrit {
		if pos < len(words) && words[pos] == "!" {
			pos++
			return tritNot(parseNot())
		}
		return parsePrimary()
	}
	parsePrimary = func() shellCondTrit {
		if pos >= len(words) {
			return tritUnknown
		}
		if words[pos] == "(" {
			pos++
			val := parseOr()
			if pos < len(words) && words[pos] == ")" {
				pos++
			}
			return val
		}
		if pos+2 < len(words) && (words[pos+1] == "=" || words[pos+1] == "==" || words[pos+1] == "!=") {
			lhs, op, rhs := words[pos], words[pos+1], words[pos+2]
			pos += 3
			varName, lit, hasAtom := shellEqualityVarAndLiteral(lhs, rhs)
			if !hasAtom {
				return tritUnknown
			}
			val := evalAtom(varName, lit)
			if op == "!=" {
				val = tritNot(val)
			}
			return val
		}
		// Consume unrecognized primary tokens up to the next logical operator or ')'.
		for pos < len(words) && words[pos] != "-a" && words[pos] != "-o" && words[pos] != "&&" && words[pos] != "||" && words[pos] != ")" {
			pos++
		}
		return tritUnknown
	}

	res := parseOr()
	if outerNeg%2 == 1 {
		res = tritNot(res)
	}
	return res
}

// evalShellCondForNonStandalone scores cond for any non-standalone deployment
// (Helm/GKE, Cloud Run, or unknown mode):
//   - tritFalse: no non-standalone deployment can enter the `then` branch (strictly standalone-only)
//   - tritTrue: every non-standalone deployment enters the `then` branch (so `else` is standalone-only)
//   - tritUnknown: both branches may be reached by non-standalone deployments.
func evalShellCondForNonStandalone(cond string) shellCondTrit {
	return evalShellCondBool(cond, func(varName, lit string) shellCondTrit {
		if !isDeploymentSelectorVar(varName) {
			return tritUnknown
		}
		if strings.ContainsAny(lit, "*?[") || helmShellGuardRE.MatchString(lit) {
			return tritUnknown
		}
		if standaloneShellGuardRE.MatchString(lit) {
			return tritFalse
		}
		return tritUnknown
	})
}

func isStandaloneShellCondition(cond string) bool {
	return evalShellCondForNonStandalone(cond) == tritFalse
}

func isNegatedStandaloneShellCondition(cond string) bool {
	return evalShellCondForNonStandalone(cond) == tritTrue
}

func conditionExcludesHelm(cond string) bool {
	return evalShellCondBool(cond, func(_, lit string) shellCondTrit {
		switch {
		case helmShellGuardRE.MatchString(lit) && !standaloneShellGuardRE.MatchString(lit):
			return tritTrue
		case standaloneShellGuardRE.MatchString(lit) && !helmShellGuardRE.MatchString(lit):
			return tritFalse
		default:
			return tritUnknown
		}
	}) == tritFalse
}

// isFenceExclusivelyStandaloneIntro reports whether precedingText restricts the
// entire following validation fence solely to standalone/Compose logs-only
// deployments (rejecting shared intros that include Helm/GKE, "all deployments",
// or a general intro followed only by a trailing standalone `-signals=logs` disclaimer).
func isFenceExclusivelyStandaloneIntro(precedingText string) bool {
	if !standaloneLogsOnlyScopeRE.MatchString(precedingText) || textMentionsHelmThreeSignals(precedingText) {
		return false
	}
	if helmOrGKETargetRE.MatchString(notForHelmRE.ReplaceAllString(precedingText, "")) {
		return false
	}
	if hasAffirmativeAllDeployments(precedingText) {
		return false
	}
	var nonEmptySents []string
	for _, para := range joinWrappedTextParagraphs(precedingText) {
		for _, sent := range splitProseSentences(para) {
			if s := strings.TrimSpace(sent); s != "" {
				nonEmptySents = append(nonEmptySents, s)
			}
		}
	}
	if len(nonEmptySents) > 1 {
		// If an earlier sentence introduces the fence generally without scoping
		// to standalone/Compose, a trailing standalone note does not exempt the
		// entire shared fence.
		first := nonEmptySents[0]
		if !standaloneLogsOnlyScopeRE.MatchString(first) && !nonHelmSkipTargetRE.MatchString(first) {
			return false
		}
	}
	return true
}

func isStandaloneCaseArmPattern(pattern string) bool {
	p := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(pattern), ")"))
	p = strings.TrimSpace(strings.TrimPrefix(p, "("))
	if p == "" || strings.Contains(p, "*") || helmShellGuardRE.MatchString(p) {
		return false
	}
	alts := strings.Split(p, "|")
	for _, alt := range alts {
		trimmed := strings.TrimSpace(alt)
		if trimmed == "" {
			return false
		}
		quoted := (len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') ||
			(len(trimmed) >= 2 && trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'')
		if !quoted && strings.ContainsAny(trimmed, " \t") {
			// Reject unquoted multi-word subshell commands such as `(echo compose | grep standalone)`.
			return false
		}
		unquoted := strings.Trim(trimmed, `"'`)
		if unquoted == "" || !standaloneShellGuardRE.MatchString(unquoted) {
			return false
		}
	}
	return len(alts) > 0
}

type shellStmtWithOp struct {
	stmt   string
	prevOp string
}

// splitSimpleShellStatementsWithOps splits a logical shell line on unquoted
// `;`, `&&`, `||`, `|` (plus `case` arm terminators `;;`, `;&`, `;;&`) while
// keeping Bash `[[ ... && ... ]]` / `[[ ... || ... ]]` expressions intact,
// recording each statement's preceding operator, and stopping at unquoted
// word-start `#` comments.
func splitSimpleShellStatementsWithOps(cmd string) []shellStmtWithOp {
	var out []shellStmtWithOp
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	doubleBracketDepth := 0
	prevOp := ""
	flush := func(nextOp string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, shellStmtWithOp{stmt: s, prevOp: prevOp})
		}
		cur.Reset()
		prevOp = nextOp
	}
	isWordBoundaryBefore := func(idx int) bool {
		if idx == 0 {
			return true
		}
		p := cmd[idx-1]
		return p == ' ' || p == '\t' || p == ';' || p == '&' || p == '|' || p == '(' || p == '!'
	}
	isWordBoundaryAfter := func(idx int) bool {
		if idx >= len(cmd) {
			return true
		}
		n := cmd[idx]
		return n == ' ' || n == '\t' || n == ';' || n == '&' || n == '|' || n == '#' || n == ')'
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\\':
			escaped = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '[':
			if i+1 < len(cmd) && cmd[i+1] == '[' && isWordBoundaryBefore(i) && isWordBoundaryAfter(i+2) {
				doubleBracketDepth++
				cur.WriteString("[[")
				i++
				continue
			}
			cur.WriteByte(c)
		case ']':
			if doubleBracketDepth > 0 && i+1 < len(cmd) && cmd[i+1] == ']' && isWordBoundaryAfter(i+2) && (i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == ')') {
				doubleBracketDepth--
				cur.WriteString("]]")
				i++
				continue
			}
			cur.WriteByte(c)
		case '#':
			if i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == ';' || cmd[i-1] == '&' || cmd[i-1] == '|' {
				flush("")
				return out
			}
			cur.WriteByte(c)
		case ';':
			if i+2 < len(cmd) && cmd[i+1] == ';' && cmd[i+2] == '&' {
				flush(";;&")
				out = append(out, shellStmtWithOp{stmt: ";;&", prevOp: ""})
				prevOp = ""
				i += 2
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == ';' {
				flush(";;")
				out = append(out, shellStmtWithOp{stmt: ";;", prevOp: ""})
				prevOp = ""
				i++
				continue
			}
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				flush(";&")
				out = append(out, shellStmtWithOp{stmt: ";&", prevOp: ""})
				prevOp = ""
				i++
				continue
			}
			flush(";")
		case '|':
			if i+1 < len(cmd) && cmd[i+1] == '|' {
				if doubleBracketDepth > 0 {
					cur.WriteString("||")
					i++
					continue
				}
				flush("||")
				i++
			} else {
				if doubleBracketDepth > 0 {
					cur.WriteByte(c)
					continue
				}
				// Preserve `|` inside `case` arm patterns (`standalone|compose)` or `(standalone|compose)`).
				rest := cmd[i+1:]
				if closeParen := strings.IndexByte(rest, ')'); closeParen >= 0 && !strings.ContainsAny(rest[:closeParen], ";\n&") {
					cur.WriteByte(c)
					continue
				}
				flush("|")
			}
		case '&':
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				if doubleBracketDepth > 0 {
					cur.WriteString("&&")
					i++
					continue
				}
				flush("&&")
				i++
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	flush("")
	return out
}

var (
	goRunValueFlags = map[string]bool{
		"-C": true, "-asmflags": true, "-buildmode": true, "-compiler": true,
		"-covermode": true, "-coverpkg": true, "-exec": true, "-gccgoflags": true,
		"-gcflags": true, "-installsuffix": true, "-ldflags": true, "-mod": true,
		"-modfile": true, "-overlay": true, "-p": true, "-pgo": true,
		"-pkgdir": true, "-tags": true, "-toolexec": true,
	}
	knownCLIBinaryTools = map[string]string{
		"bq-otel-validate":     "cmd/bq-otel-validate",
		"bq-otel-testbench":    "cmd/bq-otel-testbench",
		"bq-quarantine-replay": "cmd/bq-quarantine-replay",
	}
)

// consumeFirstShellWord splits off the first shell word from s, honoring single
// quotes, double quotes, and backslash escapes so quoted subjects with spaces
// (e.g. `case "${COLLECTOR_MODE:-docker compose}" in ...`) stay intact.
func consumeFirstShellWord(s string) (word, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$' || s[i+1] == '`') {
					escaped = true
				}
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ' ', '\t':
			return s[:i], strings.TrimLeft(s[i:], " \t"), true
		}
	}
	return s, "", true
}

// parseCLIGoRunPackage normalizes a `go run` package or `.go` file target
// relative to chdir (default ".") to its repo-relative `cmd/bq-...` tool name.
// Matches only full module import paths
// (`github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-...[@ver]`),
// `.go` file paths (e.g. `./cmd/bq-otel-validate/main.go`, or `main.go` under
// `-C ./cmd/bq-otel-validate`), or dotted local relative package paths
// (`.` / `..` / `./...` / `../...`); bare non-dotted paths like
// `cmd/bq-otel-validate` are rejected because Go treats them as stdlib/import paths.
func parseCLIGoRunPackage(pkg, chdir string) (tool string, isGoFile bool, ok bool) {
	p := pkg
	if slash := strings.LastIndexByte(p, '/'); slash >= 0 {
		if at := strings.IndexByte(p[slash+1:], '@'); at >= 0 {
			p = p[:slash+1+at]
		}
	}
	trimmedMod := strings.TrimRight(p, "/")
	if m := cliGoRunModulePkgRE.FindStringSubmatch(trimmedMod); m != nil {
		return m[1], false, true
	}
	if strings.Contains(pkg, "@") {
		return "", false, false
	}
	isGoFile = strings.HasSuffix(pkg, ".go")
	if !isGoFile {
		if pkg != "." && pkg != ".." && !strings.HasPrefix(pkg, "./") && !strings.HasPrefix(pkg, "../") {
			return "", false, false
		}
	}
	if filepath.IsAbs(pkg) || (chdir != "" && filepath.IsAbs(chdir)) {
		return "", false, false
	}
	baseDir := chdir
	if baseDir == "" {
		baseDir = "."
	}
	target := filepath.ToSlash(pkg)
	if isGoFile {
		target = path.Dir(target)
	}
	resolved := path.Clean(path.Join(filepath.ToSlash(baseDir), target))
	m := cliGoRunLocalPkgRE.FindStringSubmatch(resolved)
	if m == nil {
		return "", false, false
	}
	return m[1], isGoFile, true
}

// tokenizeGNUEnvSplitString tokenizes a GNU `env -S` / `--split-string`
// argument honoring GNU `env -S` escape and expansion rules:
//   - outside quotes, `\_` acts as a whitespace word separator and `\c`
//     stops processing the remainder of the string;
//   - when checkDollars is true (a `$` reached `env -S` literally via single
//     quotes or `\$`), any unescaped `$` outside `'...'` MUST be strictly
//     `${[A-Za-z_][A-Za-z0-9_]*}` (rejecting `$VAR`, `$1`, `${VAR:-...}`, and
//     trailing `$`, all of which cause GNU `env -S` to exit 125), and `${...}`
//     wrapped inside inner single quotes `'...'` is rejected because `env -S`
//     suppresses expansion inside single quotes.
func tokenizeGNUEnvSplitString(s string, checkDollars bool) ([]quickstartShellWord, bool) {
	var words []quickstartShellWord
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	flush := func() {
		if inToken {
			words = append(words, quickstartShellWord{text: cur.String()})
			cur.Reset()
			inToken = false
		}
	}
	parseBracedIdent := func(pos int) (end int, ok bool) {
		if pos+1 >= len(s) || s[pos+1] != '{' {
			return 0, false
		}
		j := pos + 2
		for j < len(s) {
			ch := s[j]
			if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9' && j > pos+2) || ch == '_' {
				j++
			} else {
				break
			}
		}
		if j == pos+2 || j >= len(s) || s[j] != '}' {
			return 0, false
		}
		return j, true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			if c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\') {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if checkDollars && c == '$' && i+1 < len(s) && s[i+1] == '{' {
				// Inside inner single quotes `'...'`, GNU `env -S` suppresses `${VAR}` expansion.
				return nil, false
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				if i+1 < len(s) {
					i++
					switch s[i] {
					case '_':
						cur.WriteByte(' ')
					case 't':
						cur.WriteByte('\t')
					case 'n':
						cur.WriteByte('\n')
					case 'r':
						cur.WriteByte('\r')
					default:
						cur.WriteByte(s[i])
					}
				} else {
					cur.WriteByte(c)
				}
			case '$':
				if checkDollars {
					end, ok := parseBracedIdent(i)
					if !ok {
						return nil, false
					}
					cur.WriteString(s[i : end+1])
					i = end
					continue
				}
				cur.WriteByte(c)
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			flush()
		case '#':
			if !inToken {
				return words, true
			}
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			if i+1 < len(s) {
				i++
				switch s[i] {
				case '_':
					flush()
				case 'c':
					flush()
					return words, true
				case 't':
					cur.WriteByte('\t')
					inToken = true
				case 'n':
					cur.WriteByte('\n')
					inToken = true
				case 'r':
					cur.WriteByte('\r')
					inToken = true
				default:
					cur.WriteByte(s[i])
					inToken = true
				}
			} else {
				cur.WriteByte(c)
				inToken = true
			}
		case '$':
			if checkDollars {
				end, ok := parseBracedIdent(i)
				if !ok {
					return nil, false
				}
				cur.WriteString(s[i : end+1])
				inToken = true
				i = end
				continue
			}
			cur.WriteByte(c)
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	flush()
	return words, true
}

// findCLIInvocationWithMeta reports whether metaWords executes one of the
// repository's `cmd/bq-*` CLIs (via `go [-C dir] run [-C dir] [build-flags] <pkg> [args...]`,
// direct `bq-otel-validate` / `bq-otel-testbench` / `bq-quarantine-replay`
// binaries, or `env -S` split strings validated against GNU `env -S` rules)
// and returns the canonical `cmd/bq-...` tool name plus the tool's argument slice.
// Non-executing wrappers/commands such as `command -v`, `command -V`,
// `go run -n`, `go run -exec <prog>`, misplaced `-C` flags, `go build`,
// `go test -c`, `go vet`, `go list`, or invalid `env -S` `$VAR` strings return
// ("", nil, false).
func findCLIInvocationWithMeta(metaWords []quickstartShellWord) (string, []string, bool) {
	return findCLIInvocationDepth(metaWords, 0)
}

func findCLIInvocationDepth(metaWords []quickstartShellWord, depth int) (string, []string, bool) {
	if depth > 4 {
		return "", nil, false
	}
	spliceEnvS := func(splitStr string, checkDollars bool, tail []quickstartShellWord) (string, []string, bool) {
		expanded, ok := tokenizeGNUEnvSplitString(splitStr, checkDollars)
		if !ok {
			return "", nil, false
		}
		spliced := make([]quickstartShellWord, 0, 1+len(expanded)+len(tail))
		spliced = append(spliced, quickstartShellWord{text: "env"})
		spliced = append(spliced, expanded...)
		spliced = append(spliced, tail...)
		return findCLIInvocationDepth(spliced, depth+1)
	}
	idx := 0
	for idx < len(metaWords) {
		w := metaWords[idx].text
		if strings.Contains(w, "=") && !strings.HasPrefix(w, "-") {
			idx++
			continue
		}
		switch w {
		case "command":
			idx++
			for idx < len(metaWords) {
				tok := metaWords[idx].text
				if tok == "--" {
					idx++
					break
				}
				if !strings.HasPrefix(tok, "-") || tok == "-" {
					break
				}
				// `command -v` and `command -V` query paths/descriptions without executing.
				if strings.ContainsAny(tok[1:], "vV") {
					return "", nil, false
				}
				idx++
			}
			continue
		case "env":
			idx++
			for idx < len(metaWords) {
				mt := metaWords[idx]
				tok := mt.text
				if tok == "--" {
					idx++
					break
				}
				if tok == "-" {
					idx++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					// Handle GNU `env -S <str>` / `--split-string=<str>` by validating
					// and splitting the string argument before splicing trailing args.
					if tok == "-S" || tok == "--split-string" {
						if idx+1 < len(metaWords) {
							nextMT := metaWords[idx+1]
							return spliceEnvS(nextMT.text, nextMT.hadLiteralDollar || nextMT.singleQuotedVar, metaWords[idx+2:])
						}
						return "", nil, false
					}
					if val, ok := strings.CutPrefix(tok, "--split-string="); ok {
						return spliceEnvS(val, mt.hadLiteralDollar || mt.singleQuotedVar, metaWords[idx+1:])
					}
					switch tok {
					case "-u", "--unset", "-C", "--chdir", "-P", "-a", "--argv0":
						idx += 2
						continue
					}
					if !strings.HasPrefix(tok, "--") && len(tok) > 1 {
						// Scan leading boolean short flags (`-i`, `-0`, `-v`) so clustered
						// forms like `-iS'...'`, `-iS '...'`, `-iu FOO`, `-C/tmp` all work.
						k := 1
						for k < len(tok) && (tok[k] == 'i' || tok[k] == '0' || tok[k] == 'v') {
							k++
						}
						if k < len(tok) {
							opt := tok[k]
							rest := tok[k+1:]
							if opt == 'S' {
								if rest != "" {
									return spliceEnvS(rest, mt.hadLiteralDollar || mt.singleQuotedVar, metaWords[idx+1:])
								}
								if idx+1 < len(metaWords) {
									nextMT := metaWords[idx+1]
									return spliceEnvS(nextMT.text, nextMT.hadLiteralDollar || nextMT.singleQuotedVar, metaWords[idx+2:])
								}
								return "", nil, false
							}
							if (opt == 'u' || opt == 'C' || opt == 'P' || opt == 'a') && rest == "" {
								idx += 2
								continue
							}
						}
					}
					idx++
					continue
				}
				if strings.Contains(tok, "=") {
					idx++
					continue
				}
				break
			}
			continue
		case "exec":
			idx++
			for idx < len(metaWords) {
				tok := metaWords[idx].text
				if tok == "--" {
					idx++
					break
				}
				if tok == "-a" && idx+1 < len(metaWords) {
					idx += 2
					continue
				}
				if strings.HasPrefix(tok, "-") && tok != "-" {
					idx++
					continue
				}
				break
			}
			continue
		case "time":
			idx++
			for idx < len(metaWords) {
				tok := metaWords[idx].text
				if tok == "--" {
					idx++
					break
				}
				if (tok == "-f" || tok == "-o") && idx+1 < len(metaWords) {
					idx += 2
					continue
				}
				if strings.HasPrefix(tok, "-") && tok != "-" {
					idx++
					continue
				}
				break
			}
			continue
		}
		break
	}
	if idx >= len(metaWords) {
		return "", nil, false
	}
	words := make([]string, len(metaWords))
	for i, mw := range metaWords {
		words[i] = mw.text
	}
	cmd := words[idx]
	// Direct binary execution: `bq-otel-validate`, `./bq-otel-validate`, or
	// `/path/to/bq-otel-validate` (excluding the Go package directory `/cmd/...`).
	base := cmd
	if slash := strings.LastIndexByte(cmd, '/'); slash >= 0 {
		base = cmd[slash+1:]
	}
	if tool, ok := knownCLIBinaryTools[base]; ok && !strings.HasSuffix(cmd, "/"+tool) {
		return tool, words[idx+1:], true
	}
	// `go [-C dir] run [-C dir] [build-flags] <pkg> [args...]`
	// Per `go` CLI rules, `-C` / `--C` may appear at most once and ONLY as the
	// first flag (either right after `go`, or as the first flag right after `run`).
	if cmd == "go" {
		chdir := ""
		hasChdir := false
		subIdx := idx + 1
		if subIdx < len(words) {
			tok := words[subIdx]
			switch {
			case (tok == "-C" || tok == "--C") && subIdx+1 < len(words):
				chdir = words[subIdx+1]
				hasChdir = true
				subIdx += 2
			case strings.HasPrefix(tok, "-C="):
				chdir = strings.TrimPrefix(tok, "-C=")
				hasChdir = true
				subIdx++
			case strings.HasPrefix(tok, "--C="):
				chdir = strings.TrimPrefix(tok, "--C=")
				hasChdir = true
				subIdx++
			}
		}
		if subIdx < len(words) && words[subIdx] == "run" {
			for i := subIdx + 1; i < len(words); i++ {
				tok := words[i]
				if tok == "--" {
					if i+1 < len(words) {
						if tool, isGoFile, ok := parseCLIGoRunPackage(words[i+1], chdir); ok {
							argStart := i + 2
							if isGoFile {
								for argStart < len(words) && strings.HasSuffix(words[argStart], ".go") {
									argStart++
								}
							}
							return tool, words[argStart:], true
						}
					}
					return "", nil, false
				}
				if strings.HasPrefix(tok, "-") {
					flagKey := tok
					if strings.HasPrefix(flagKey, "--") {
						flagKey = flagKey[1:]
					}
					// `go run -n` prints commands without executing them.
					if flagKey == "-n" {
						return "", nil, false
					}
					if val, ok := strings.CutPrefix(flagKey, "-n="); ok {
						if b, err := strconv.ParseBool(val); err != nil || b {
							return "", nil, false
						}
						continue
					}
					// `go run -exec <prog>` delegates execution to an arbitrary wrapper
					// (e.g. `-exec true`), so it cannot be trusted to run the validator.
					if flagKey == "-exec" {
						if i+1 < len(words) && strings.TrimSpace(words[i+1]) != "" {
							return "", nil, false
						}
						i++
						continue
					}
					if val, ok := strings.CutPrefix(flagKey, "-exec="); ok {
						if strings.TrimSpace(val) != "" {
							return "", nil, false
						}
						continue
					}
					// `-C` / `--C` after `run` is valid ONLY when it is the very first
					// flag after `run` and no `-C` was already passed before `run`.
					if flagKey == "-C" {
						if i != subIdx+1 || hasChdir || i+1 >= len(words) {
							return "", nil, false
						}
						chdir = words[i+1]
						hasChdir = true
						i++
						continue
					}
					if val, ok := strings.CutPrefix(flagKey, "-C="); ok {
						if i != subIdx+1 || hasChdir {
							return "", nil, false
						}
						chdir = val
						hasChdir = true
						continue
					}
					if !strings.Contains(flagKey, "=") && goRunValueFlags[flagKey] && i+1 < len(words) {
						i++
					}
					continue
				}
				if tool, isGoFile, ok := parseCLIGoRunPackage(tok, chdir); ok {
					argStart := i + 1
					if isGoFile {
						for argStart < len(words) && strings.HasSuffix(words[argStart], ".go") {
							argStart++
						}
					}
					return tool, words[argStart:], true
				}
				return "", nil, false
			}
		}
	}
	return "", nil, false
}

// findValidateInvocationArgsWithMeta reports whether metaWords actually
// executes bq-otel-validate and returns the validator's arguments.
func findValidateInvocationArgsWithMeta(metaWords []quickstartShellWord) ([]string, bool) {
	tool, args, ok := findCLIInvocationWithMeta(metaWords)
	if !ok || tool != "cmd/bq-otel-validate" {
		return nil, false
	}
	return args, true
}

// stripLeadingShellControlPrefix removes leading `then`/`else`/`do` keywords or
// single-line `case <word> in arm)` prefixes so callers inspecting individual
// shell statements can recognize commands placed inline after control keywords.
func stripLeadingShellControlPrefix(stmt string) string {
	s := strings.TrimSpace(stmt)
	for {
		w, rest, ok := consumeFirstShellWord(s)
		if !ok {
			return s
		}
		switch w {
		case "then", "else", "do":
			s = rest
			continue
		case "case":
			_, afterSubject, hasSubj := consumeFirstShellWord(rest)
			if !hasSubj {
				return ""
			}
			kw, afterIn, hasIn := consumeFirstShellWord(afterSubject)
			if !hasIn || kw != "in" {
				return ""
			}
			s = afterIn
			continue
		}
		if closeIdx := strings.IndexByte(s, ')'); closeIdx > 0 && !strings.Contains(s[1:closeIdx], "(") && !strings.Contains(s[:closeIdx], "bq-otel-") && !strings.Contains(s[:closeIdx], "bq-quarantine-") {
			if strings.TrimSpace(s[closeIdx+1:]) != "" {
				s = strings.TrimSpace(s[closeIdx+1:])
				continue
			}
		}
		return s
	}
}

func blockHasValidateInvocation(body string) bool {
	for _, cmd := range logicalShellCommands(body) {
		for _, item := range splitSimpleShellStatementsWithOps(cmd) {
			stmt := stripLeadingShellControlPrefix(item.stmt)
			if stmt == "" {
				continue
			}
			if _, ok := findValidateInvocationArgsWithMeta(splitQuickstartShellWordsWithMeta(stmt)); ok {
				return true
			}
		}
	}
	return false
}

// validateSharedValidateCommands inspects actual `bq-otel-validate` shell
// commands inside a shared validation fence (not explicitly scoped solely to
// standalone/Compose logs-only) and rejects any `-signals` / `--signals` flag
// (equals or space-separated) that omits traces, logs, or metrics unless the
// command is gated inside an explicit standalone/Compose shell branch (including
// the `else` branch of an inverted `if [ "$MODE" != standalone ]` guard). Every
// shared fence must also retain at least one Helm-reachable three-signal
// `bq-otel-validate` invocation (commands inside `if [ "$MODE" != helm ]` /
// `!= gke` branches do not earn three-signal credit).
func validateSharedValidateCommands(b fencedBlock) []string {
	var problems []string
	if isFenceExclusivelyStandaloneIntro(b.precedingText) {
		return nil
	}
	type validateBranchKind uint8
	const (
		validateBranchShared validateBranchKind = iota
		validateBranchStandaloneOnly
		validateBranchExcludesHelm
	)
	type ifFrame struct {
		kind     validateBranchKind
		elseKind validateBranchKind
	}
	type caseFrame struct {
		kind                  validateBranchKind
		isDeployVar           bool
		nonStandaloneFallthru bool
	}
	classifyIfCond := func(cond string) ifFrame {
		switch {
		case isStandaloneShellCondition(cond):
			return ifFrame{kind: validateBranchStandaloneOnly, elseKind: validateBranchShared}
		case isNegatedStandaloneShellCondition(cond):
			return ifFrame{kind: validateBranchShared, elseKind: validateBranchStandaloneOnly}
		case conditionExcludesHelm(cond):
			return ifFrame{kind: validateBranchExcludesHelm, elseKind: validateBranchShared}
		default:
			return ifFrame{kind: validateBranchShared, elseKind: validateBranchShared}
		}
	}
	var ifStack []ifFrame
	var caseStack []caseFrame
	inIfCond := false
	currentBranchKind := func() validateBranchKind {
		kind := validateBranchShared
		for _, f := range ifStack {
			if f.kind == validateBranchStandaloneOnly {
				return validateBranchStandaloneOnly
			}
			if f.kind == validateBranchExcludesHelm {
				kind = validateBranchExcludesHelm
			}
		}
		for _, cf := range caseStack {
			if cf.kind == validateBranchStandaloneOnly {
				return validateBranchStandaloneOnly
			}
			if cf.kind == validateBranchExcludesHelm {
				kind = validateBranchExcludesHelm
			}
		}
		return kind
	}
	sharedThreeSignalCmdCount := 0
	for _, cmd := range logicalShellCommands(b.body) {
		stmts := splitSimpleShellStatementsWithOps(cmd)
		prevStmtKind := validateBranchShared
		for _, item := range stmts {
			stmt := strings.TrimSpace(item.stmt)
			if stmt == "" {
				continue
			}
			// Track if/elif/else/fi and case/...)/;;/;&/;;&/esac branch scopes.
			if stmt == ";;" || stmt == ";;&" {
				if len(caseStack) > 0 {
					top := &caseStack[len(caseStack)-1]
					top.kind = validateBranchShared
					top.nonStandaloneFallthru = false
				}
				prevStmtKind = validateBranchShared
				continue
			}
			if stmt == ";&" {
				if len(caseStack) > 0 {
					top := &caseStack[len(caseStack)-1]
					// Unconditional fallthrough into the next arm: if this arm was
					// reachable by non-standalone modes, the next arm is too.
					top.nonStandaloneFallthru = top.kind != validateBranchStandaloneOnly
					top.kind = validateBranchShared
				}
				prevStmtKind = validateBranchShared
				continue
			}
			sepIdx := strings.IndexAny(stmt, " \t")
			firstWord, rest := stmt, ""
			if sepIdx >= 0 {
				firstWord = stmt[:sepIdx]
				rest = strings.TrimSpace(stmt[sepIdx+1:])
			}
			if inIfCond && firstWord != "then" {
				if len(ifStack) > 0 {
					top := &ifStack[len(ifStack)-1]
					switch item.prevOp {
					case "||":
						// Disjunctive condition (`if [ ... = standalone ] || [ ... = gke ]`)
						// is neither standalone-only nor pure negated-standalone.
						if top.kind == validateBranchStandaloneOnly {
							top.kind = validateBranchShared
						}
						if top.kind == validateBranchExcludesHelm && !conditionExcludesHelm(stmt) {
							top.kind = validateBranchShared
						}
						top.elseKind = validateBranchShared
					case "&&":
						if isStandaloneShellCondition(stmt) {
							top.kind = validateBranchStandaloneOnly
							top.elseKind = validateBranchShared
						} else if conditionExcludesHelm(stmt) && top.kind == validateBranchShared {
							top.kind = validateBranchExcludesHelm
						}
						if !isNegatedStandaloneShellCondition(stmt) && top.elseKind == validateBranchStandaloneOnly {
							top.elseKind = validateBranchShared
						}
					}
				}
				continue
			}
			switch firstWord {
			case "if":
				ifStack = append(ifStack, classifyIfCond(rest))
				inIfCond = true
				prevStmtKind = validateBranchShared
				continue
			case "elif":
				if len(ifStack) > 0 {
					ifStack[len(ifStack)-1] = classifyIfCond(rest)
				}
				inIfCond = true
				prevStmtKind = validateBranchShared
				continue
			case "else":
				if len(ifStack) > 0 {
					top := &ifStack[len(ifStack)-1]
					top.kind = top.elseKind
					top.elseKind = validateBranchShared
				}
				inIfCond = false
				stmt = rest
				if stmt == "" {
					prevStmtKind = validateBranchShared
					continue
				}
			case "fi":
				if len(ifStack) > 0 {
					ifStack = ifStack[:len(ifStack)-1]
				}
				inIfCond = false
				prevStmtKind = validateBranchShared
				continue
			case "case":
				subjectWord, afterSubject, hasSubj := consumeFirstShellWord(rest)
				subjectClean := stripShellParamExpansionDefaults(strings.Trim(subjectWord, `"'`))
				subjVar, hasSubjVar := extractShellVarNameFromWord(subjectClean)
				caseStack = append(caseStack, caseFrame{isDeployVar: hasSubjVar && isDeploymentSelectorVar(subjVar)})
				prevStmtKind = validateBranchShared
				// Handle single-line `case "$MODE" in arm) cmd ;; esac` (including quoted
				// subjects containing whitespace such as `case "${COLLECTOR_MODE:-docker compose}" in ...`)
				// by consuming the first shell word quote-aware before matching `in`.
				if !hasSubj {
					continue
				}
				kw, afterIn, hasIn := consumeFirstShellWord(afterSubject)
				if hasIn && kw == "in" {
					stmt = strings.TrimSpace(afterIn)
					if stmt == "" {
						continue
					}
				} else {
					continue
				}
			case "esac":
				if len(caseStack) > 0 {
					caseStack = caseStack[:len(caseStack)-1]
				}
				prevStmtKind = validateBranchShared
				continue
			case "then":
				inIfCond = false
				stmt = rest
				if stmt == "" {
					continue
				}
			}
			if len(caseStack) > 0 {
				if closeIdx := strings.IndexByte(stmt, ')'); closeIdx > 0 && !strings.Contains(stmt[1:closeIdx], "(") && !strings.Contains(stmt[:closeIdx], "bq-otel-validate") {
					top := &caseStack[len(caseStack)-1]
					armKind := validateBranchShared
					if top.isDeployVar && isStandaloneCaseArmPattern(stmt[:closeIdx+1]) {
						armKind = validateBranchStandaloneOnly
					}
					if top.nonStandaloneFallthru {
						armKind = validateBranchShared
						top.nonStandaloneFallthru = false
					}
					top.kind = armKind
					stmt = strings.TrimSpace(stmt[closeIdx+1:])
					if stmt == "" {
						prevStmtKind = validateBranchShared
						continue
					}
				}
			}
			if item.prevOp == "||" {
				prevStmtKind = validateBranchShared
			}
			branchKind := currentBranchKind()
			if item.prevOp == "&&" && prevStmtKind != validateBranchShared {
				if prevStmtKind == validateBranchStandaloneOnly {
					branchKind = validateBranchStandaloneOnly
				} else if branchKind == validateBranchShared {
					branchKind = prevStmtKind
				}
			}
			trimmedCond := stmt
			for strings.HasPrefix(trimmedCond, "!") {
				afterBang := trimmedCond[1:]
				if afterBang == "" || (afterBang[0] != ' ' && afterBang[0] != '\t') {
					break
				}
				trimmedCond = strings.TrimLeft(afterBang, " \t")
			}
			if strings.HasPrefix(trimmedCond, "[") || strings.HasPrefix(trimmedCond, "test ") {
				if item.prevOp == "||" {
					prevStmtKind = validateBranchShared
				} else {
					prevStmtKind = classifyIfCond(stmt).kind
				}
				continue
			}
			args, isValidateRun := findValidateInvocationArgsWithMeta(splitQuickstartShellWordsWithMeta(stmt))
			if !isValidateRun {
				prevStmtKind = validateBranchShared
				continue
			}
			standaloneGated := branchKind == validateBranchStandaloneOnly
			cmdValidThreeSignal := branchKind == validateBranchShared
			for i := 0; i < len(args); i++ {
				tok := args[i]
				if tok == "--" {
					break
				}
				var sigVal string
				var flagName string
				switch {
				case strings.HasPrefix(tok, "-signals="):
					flagName = "-signals"
					sigVal = strings.TrimPrefix(tok, "-signals=")
				case strings.HasPrefix(tok, "--signals="):
					flagName = "--signals"
					sigVal = strings.TrimPrefix(tok, "--signals=")
				case tok == "-signals" || tok == "--signals":
					flagName = tok
					if i+1 < len(args) {
						sigVal = args[i+1]
						i++
					}
				default:
					continue
				}
				sigs, err := validate.ParseSignals(sigVal)
				if err != nil {
					cmdValidThreeSignal = false
					problems = append(problems, fmt.Sprintf("shared bq-otel-validate command has invalid %s=%q: %v", flagName, sigVal, err))
					continue
				}
				seen := map[validate.Signal]bool{}
				for _, sig := range sigs {
					seen[sig] = true
				}
				if standaloneGated {
					if !seen[validate.SignalLogs] {
						problems = append(problems, fmt.Sprintf("standalone logs-only bq-otel-validate branch must include logs signal, got %s=%q", flagName, sigVal))
					}
					continue
				}
				if !seen[validate.SignalTraces] || !seen[validate.SignalLogs] || !seen[validate.SignalMetrics] {
					cmdValidThreeSignal = false
					problems = append(problems, fmt.Sprintf("shared bq-otel-validate command must validate all three signals (traces, logs, metrics) rather than narrowing with %s=%q", flagName, sigVal))
				}
			}
			if cmdValidThreeSignal {
				sharedThreeSignalCmdCount++
			}
			prevStmtKind = validateBranchShared
		}
	}
	if sharedThreeSignalCmdCount == 0 && len(problems) == 0 {
		problems = append(problems, "shared bq-otel-validate fence must include at least one non-standalone-gated three-signal bq-otel-validate command (traces, logs, metrics)")
	}
	return problems
}

// extractShellInlineComment splits a non-heredoc-body shell line into its
// executable prefix and any unquoted `# ...` inline comment (honoring single
// quotes, double quotes, backslash escapes, and POSIX word-start `#` rules).
func extractShellInlineComment(line string) (code, comment string) {
	code, rawComment := splitShellLineComment(line)
	if rawComment == "" {
		return line, ""
	}
	return code, strings.TrimSpace(strings.TrimPrefix(strings.TrimLeft(rawComment, " \t"), "#"))
}

// splitShellLineComment splits a shell line into its executable prefix (without
// trailing whitespace before `#`) and raw trailing comment suffix (preserving
// the leading whitespace and `#` so callers can reattach comments verbatim).
func splitShellLineComment(line string) (code, rawComment string) {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';' || line[i-1] == '&' || line[i-1] == '|' || line[i-1] == '(' || line[i-1] == ')' {
				start := i
				for start > 0 && (line[start-1] == ' ' || line[start-1] == '\t') {
					start--
				}
				return line[:start], line[start:]
			}
		}
	}
	return line, ""
}

// extractUnquotedHeredoc scans a non-comment shell command prefix outside
// single/double quotes and backslash escapes for a heredoc redirection (`<<` or
// `<<-`), rejecting Bash here-strings (`<<<`) and decoding quoted or
// backslash-escaped delimiters such as `<<'EOF'`, `<<"EOF"`, and `<<\EOF`.
func extractUnquotedHeredoc(code string) (delim string, stripTabs bool, ok bool) {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(code); i++ {
		c := code[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '<':
			if i+1 >= len(code) || code[i+1] != '<' {
				continue
			}
			// Reject Bash here-strings (`<<<`) and longer runs of `<`.
			if (i > 0 && code[i-1] == '<') || (i+2 < len(code) && code[i+2] == '<') {
				for i+1 < len(code) && code[i+1] == '<' {
					i++
				}
				continue
			}
			j := i + 2
			st := false
			if j < len(code) && code[j] == '-' {
				st = true
				j++
			}
			for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
				j++
			}
			var d strings.Builder
			dSingle, dDouble, dEsc := false, false, false
			for j < len(code) {
				ch := code[j]
				if dEsc {
					d.WriteByte(ch)
					dEsc = false
					j++
					continue
				}
				if dSingle {
					if ch == '\'' {
						dSingle = false
					} else {
						d.WriteByte(ch)
					}
					j++
					continue
				}
				if dDouble {
					switch ch {
					case '\\':
						if j+1 < len(code) && (code[j+1] == '"' || code[j+1] == '\\' || code[j+1] == '$' || code[j+1] == '`') {
							dEsc = true
						} else {
							d.WriteByte(ch)
						}
					case '"':
						dDouble = false
					default:
						d.WriteByte(ch)
					}
					j++
					continue
				}
				switch ch {
				case ' ', '\t', '\r', '\n', ';', '&', '|', '<', '>', '(', ')':
					j = len(code)
				case '\\':
					dEsc = true
					j++
				case '\'':
					dSingle = true
					j++
				case '"':
					dDouble = true
					j++
				default:
					d.WriteByte(ch)
					j++
				}
			}
			if !dSingle && !dDouble && !dEsc && d.Len() > 0 {
				return d.String(), st, true
			}
		}
	}
	return "", false, false
}

// smokeCommentTellsHelmToSkipTraces checks both full-line `#` comment blocks
// (joining wrapped contiguous `#` lines) and inline `# ...` comments on
// command/heredoc lines inside the smoke fence (skipping heredoc bodies and
// quoted `#` characters), rejecting comments that tell Helm users to skip
// traces/spans/validation regardless of word order while allowing negated
// cautions and unrelated skips such as `skip the port-forward`.
func smokeCommentTellsHelmToSkipTraces(body string) bool {
	var cur []string
	checkBuf := func() bool {
		if len(cur) == 0 {
			return false
		}
		para := strings.Join(cur, " ")
		cur = nil
		activeHelm := false
		for _, sent := range splitProseSentences(para) {
			tellsSkip, nextHelm := clauseTellsHelmToSkipTracesWithSubject(sent, activeHelm)
			if tellsSkip {
				return true
			}
			activeHelm = nextHelm
		}
		return false
	}
	heredocDelim := ""
	heredocStripTabs := false
	for _, line := range docsLines(body) {
		if heredocDelim != "" {
			candidate := line
			if heredocStripTabs {
				candidate = strings.TrimLeft(line, "\t")
			}
			if candidate == heredocDelim {
				heredocDelim = ""
				heredocStripTabs = false
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			content := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
			if content == "" {
				if checkBuf() {
					return true
				}
				continue
			}
			cur = append(cur, content)
			continue
		}
		if checkBuf() {
			return true
		}
		code, inlineComment := extractShellInlineComment(line)
		if inlineComment != "" {
			activeHelm := false
			for _, sent := range splitProseSentences(inlineComment) {
				tellsSkip, nextHelm := clauseTellsHelmToSkipTracesWithSubject(sent, activeHelm)
				if tellsSkip {
					return true
				}
				activeHelm = nextHelm
			}
		}
		if delim, st, ok := extractUnquotedHeredoc(code); ok {
			heredocDelim = delim
			heredocStripTabs = st
		}
	}
	return checkBuf()
}

// findBulletContaining finds a Markdown list item starting with "- " whose full
// text (including indented continuation lines and nested blocks) contains needle.
func findBulletContaining(doc, needle string) string {
	lines := docsLines(doc)
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "- ") {
			continue
		}
		var buf strings.Builder
		buf.WriteString(lines[i])
		inFence := false
		for j := i + 1; j < len(lines); j++ {
			line := lines[j]
			trimmed := strings.TrimSpace(line)
			if inFence {
				buf.WriteByte('\n')
				buf.WriteString(line)
				if trimmed == "```" {
					inFence = false
				}
				continue
			}
			if trimmed == "" {
				// Keep blank line only if followed by indented continuation content.
				if j+1 < len(lines) && (strings.HasPrefix(lines[j+1], "  ") || strings.HasPrefix(lines[j+1], "\t")) {
					buf.WriteByte('\n')
					continue
				}
				break
			}
			if !strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "\t") {
				break
			}
			if fencedCodeHeaderRE.MatchString(trimmed) {
				inFence = true
			}
			buf.WriteByte('\n')
			buf.WriteString(line)
		}
		item := buf.String()
		if strings.Contains(item, needle) {
			return item
		}
	}
	return ""
}

// codeContextAt reports whether pos in doc is inside a fenced code block (and
// its language), or inside an inline backtick code span.
func codeContextAt(doc string, pos int) (inFence bool, fenceLang string, inInline bool) {
	fenceBQDepth := 0
	lineStart := 0
	for i := 0; i < pos; i++ {
		if doc[i] == '\n' {
			bqDepth, stripped := stripBlockquotePrefix(doc[lineStart:i])
			line := strings.TrimSpace(stripped)
			if inFence && bqDepth < fenceBQDepth {
				inFence = false
				fenceLang = ""
				fenceBQDepth = 0
			}
			if !inFence {
				if m := fencedCodeHeaderRE.FindStringSubmatch(line); m != nil {
					inFence = true
					fenceLang = strings.ToLower(m[1])
					fenceBQDepth = bqDepth
				}
			} else if line == "```" && bqDepth == fenceBQDepth {
				inFence = false
				fenceLang = ""
				fenceBQDepth = 0
			}
			lineStart = i + 1
		}
	}
	if inFence {
		curBQDepth, _ := stripBlockquotePrefix(doc[lineStart:pos])
		if curBQDepth >= fenceBQDepth {
			return true, fenceLang, false
		}
		inFence = false
		fenceLang = ""
	}
	openTicks := 0
	for i := lineStart; i < pos; {
		if doc[i] != '`' {
			i++
			continue
		}
		j := i
		for j < pos && doc[j] == '`' {
			j++
		}
		runLen := j - i
		if openTicks == 0 {
			openTicks = runLen
		} else if runLen == openTicks {
			openTicks = 0
		}
		i = j
	}
	return false, "", openTicks > 0
}

// isQuotedTokenOnLine reports whether the slice doc[start:end] lies inside a
// single- or double-quoted string on its line (e.g. `"ghcr.io/...:0.2.0;"` or
// `'ghcr.io/...:0.2.0;'`), ignoring English contractions such as `don't` / `chart's`.
func isQuotedTokenOnLine(doc string, start, end int) bool {
	lineStart := strings.LastIndexByte(doc[:start], '\n') + 1
	lineEnd := len(doc)
	if nl := strings.IndexByte(doc[end:], '\n'); nl >= 0 {
		lineEnd = end + nl
	}
	inSingle := false
	inDouble := false
	escaped := false
	for i := lineStart; i < start; i++ {
		c := doc[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			// Do not treat English apostrophes (e.g. don't, chart's) as opening shell quotes.
			if i == lineStart || !unicode.IsLetter(rune(doc[i-1])) && !unicode.IsDigit(rune(doc[i-1])) {
				inSingle = true
			}
		case '"':
			inDouble = true
		}
	}
	if inSingle {
		return strings.IndexByte(doc[end:lineEnd], '\'') >= 0
	}
	if inDouble {
		return strings.IndexByte(doc[end:lineEnd], '"') >= 0
	}
	return false
}

// extractCollectorImageTag extracts the image tag matched by collectorImageRefRE
// at loc, stripping trailing sentence punctuation only for unquoted prose, and
// treating `;` as a shell command separator only when unquoted in a shell fence
// (or followed by another command inside an inline code span) so malformed
// quoted or inline-code tags such as "ghcr.io/...:0.2.0;" and backticked
// `ghcr.io/...:0.2.0;` fail.
func extractCollectorImageTag(doc string, loc []int) string {
	if loc[2] < 0 || loc[3] < 0 {
		return ""
	}
	gotTag := doc[loc[2]:loc[3]]
	quoted := isQuotedTokenOnLine(doc, loc[0], loc[3])
	inFence, fenceLang, inInline := codeContextAt(doc, loc[0])
	if !inFence && !inInline {
		if quoted {
			return gotTag
		}
		return strings.TrimRight(gotTag, ".,;:")
	}
	if quoted {
		return gotTag
	}
	if inFence && (fenceLang == "bash" || fenceLang == "sh") {
		if semi := strings.IndexByte(gotTag, ';'); semi >= 0 {
			return gotTag[:semi]
		}
		return gotTag
	}
	if inInline {
		if semi := strings.IndexByte(gotTag, ';'); semi >= 0 {
			// In inline code, only treat `;` as a shell separator if more command
			// content follows before the closing backtick (not `` `...:0.2.0;` ``).
			afterSemiPos := loc[2] + semi + 1
			lineEnd := len(doc)
			if nl := strings.IndexByte(doc[afterSemiPos:], '\n'); nl >= 0 {
				lineEnd = afterSemiPos + nl
			}
			rest := doc[afterSemiPos:lineEnd]
			if tick := strings.IndexByte(rest, '`'); tick >= 0 {
				if strings.TrimSpace(rest[:tick]) != "" {
					return gotTag[:semi]
				}
			}
		}
	}
	return gotTag
}

func quickstartProblems(tb testing.TB, doc string, in quickstartInputs) []string {
	tb.Helper()
	doc = docsNormalizeEOL(doc)
	var problems []string

	// 1. Relative markdown links and #anchors must resolve cleanly.
	prose := stripFencedBlocks(doc)
	anchorCache := map[string]map[string]bool{}
	linkCount := 0
	for _, m := range markdownLinkRE.FindAllStringSubmatch(prose, -1) {
		target := m[1]
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		linkCount++
		pathPart, anchor, hasAnchor := strings.Cut(target, "#")
		var resolved string
		if pathPart == "" {
			resolved = filepath.Join(in.repoRoot, filepath.FromSlash(quickstartRelPath))
		} else {
			resolved = filepath.Join(in.repoRoot, "docs", filepath.FromSlash(pathPart))
		}
		info, err := os.Stat(resolved)
		if err != nil {
			problems = append(problems, fmt.Sprintf("broken relative link %q: %v", target, err))
			continue
		}
		if hasAnchor {
			if info.IsDir() {
				problems = append(problems, fmt.Sprintf("link %q has anchor #%s on a directory", target, anchor))
				continue
			}
			anchors, ok := anchorCache[resolved]
			if !ok {
				raw, rerr := os.ReadFile(resolved)
				if rerr != nil {
					problems = append(problems, fmt.Sprintf("reading link target %q: %v", target, rerr))
					continue
				}
				anchors = collectMarkdownAnchors(string(raw))
				anchorCache[resolved] = anchors
			}
			if !anchors[anchor] {
				problems = append(problems, fmt.Sprintf("broken anchor %q in link %q", "#"+anchor, target))
			}
		}
	}
	if linkCount == 0 {
		problems = append(problems, "docs/quickstart.md contains no relative markdown links to verify")
	}

	// 2. Every container image tag occurrence in docs/quickstart.md (including NOTE
	//    callouts) must match Helm values.yaml image.tag (falling back to Chart.yaml
	//    appVersion when image.tag is empty). Trailing sentence punctuation is stripped
	//    only outside inline-code backticks so `:0.2.0.` inside backticks fails.
	wantTag, err := expectedHelmImageTag(in.helmValues, in.helmChart)
	if err != nil {
		problems = append(problems, err.Error())
	} else {
		imageMatches := collectorImageRefRE.FindAllStringSubmatchIndex(doc, -1)
		if len(imageMatches) < 2 {
			problems = append(problems, fmt.Sprintf("docs/quickstart.md references ghcr.io/googlecloudplatform/bq-otel-collector %d times, want >= 2", len(imageMatches)))
		}
		for i, loc := range imageMatches {
			gotTag := extractCollectorImageTag(doc, loc)
			if gotTag != wantTag {
				problems = append(problems, fmt.Sprintf("container image reference #%d has tag %q, want %q (from Helm values.yaml/Chart.yaml)", i+1, gotTag, wantTag))
			}
		}
	}

	// 3. Validate Track B YAML snippet directly and merged over example/otel-collector-high-volume-logs.yaml.
	blocks := extractFencedBlocks(doc)
	trackBFound := false
	for _, b := range blocks {
		if b.lang != "yaml" && b.lang != "yml" {
			continue
		}
		expanded := deployEnvironment.Replace(b.body)
		if idx := strings.Index(expanded, "${"); idx >= 0 {
			problems = append(problems, fmt.Sprintf("YAML snippet has unresolved placeholder near %q", expanded[idx:min(len(expanded), idx+32)]))
			continue
		}
		var parsed map[string]any
		if err := yaml.Unmarshal([]byte(expanded), &parsed); err != nil {
			problems = append(problems, fmt.Sprintf("invalid YAML snippet: %v", err))
			continue
		}
		exporters, ok := parsed["exporters"].(map[string]any)
		if !ok {
			continue
		}
		bqSection, ok := exporters["bigquery"].(map[string]any)
		if !ok {
			continue
		}
		trackBFound = true

		snippetCfg, err := decodeQuickstartBigQuerySection(bqSection)
		if err != nil {
			problems = append(problems, "Track B YAML snippet: "+err.Error())
		} else if snippetCfg.AutoCreate.Dataset || snippetCfg.AutoCreate.Tables {
			problems = append(problems, "Track B YAML snippet leaves auto_create.dataset or auto_create.tables enabled")
		}

		var baseDoc map[string]any
		if err := yaml.Unmarshal([]byte(deployEnvironment.Replace(in.highVolExampleYAML)), &baseDoc); err != nil {
			problems = append(problems, fmt.Sprintf("parsing example/otel-collector-high-volume-logs.yaml: %v", err))
		} else {
			merged := confmap.NewFromStringMap(baseDoc)
			if err := merged.Merge(confmap.NewFromStringMap(parsed)); err != nil {
				problems = append(problems, fmt.Sprintf("merging Track B YAML over high-volume example: %v", err))
			} else if sub, err := merged.Sub("exporters::bigquery"); err != nil {
				problems = append(problems, fmt.Sprintf("reading merged exporters::bigquery: %v", err))
			} else if mergedCfg, err := decodeQuickstartBigQuerySection(sub.ToStringMap()); err != nil {
				problems = append(problems, "merged Track B config: "+err.Error())
			} else if mergedCfg.AutoCreate.Dataset || mergedCfg.AutoCreate.Tables {
				problems = append(problems, fmt.Sprintf("Track B merged with example/otel-collector-high-volume-logs.yaml inherits auto_create=%+v; snippet must explicitly disable auto_create.dataset and auto_create.tables", mergedCfg.AutoCreate))
			}
		}

		if procs, ok := parsed["processors"].(map[string]any); ok {
			if batch, ok := procs["batch"].(map[string]any); ok {
				if _, hasMax := batch["send_batch_max_size"]; hasMax && snippetCfg != nil && snippetCfg.Logs.SynthesizeInsertID {
					problems = append(problems, "Track B batch processor must not set send_batch_max_size when logs.synthesize_insert_id is true")
				}
			}
		}

		if !strings.Contains(b.precedingText, "otelcol-bq --config") || !strings.Contains(b.precedingText, "values-high-volume-logs.yaml") {
			problems = append(problems, "Track B prose must explain which deployment consumes the merged config (otelcol-bq --config / values-high-volume-logs.yaml)")
		}
		if !strings.Contains(b.precedingText, "example/otel-collector-high-volume-logs.yaml") {
			problems = append(problems, "Track B prose must reference example/otel-collector-high-volume-logs.yaml for the standalone logs-only pipeline")
		}
		if !textMentionsHelmThreeSignals(b.precedingText) || !standaloneLogsOnlyScopeRE.MatchString(b.precedingText) {
			problems = append(problems, "Track B prose must distinguish Helm (always renders traces, logs, and metrics pipelines) from the standalone/Docker Compose logs-only config")
		}
		if sectionRecommendsSignalsLogsForHelm(b.precedingText) {
			problems = append(problems, "Track B prose must not recommend -signals=logs for Helm (Helm always wires traces, logs, and metrics)")
		}
		if textTellsHelmToSkipTraces(b.precedingText) {
			problems = append(problems, "Track B prose must not tell Helm users to skip /v1/traces or otel_spans_dedup (Helm always wires traces, logs, and metrics)")
		}
	}
	if !trackBFound {
		problems = append(problems, "docs/quickstart.md missing Track B YAML snippet with exporters.bigquery")
	}

	// 4. Validate referenced Terraform variables (quoted, unquoted, and space-separated)
	//    against all deploy/terraform/*.tf variable declarations.
	tfVarMatches := tfVarUsageRE.FindAllStringSubmatch(doc, -1)
	if len(tfVarMatches) == 0 {
		problems = append(problems, "docs/quickstart.md references no Terraform -var flags")
	}
	for _, m := range tfVarMatches {
		if !in.tfVariables[m[1]] {
			problems = append(problems, fmt.Sprintf("unknown Terraform variable %q not defined in deploy/terraform/*.tf", m[1]))
		}
	}

	// 5. Validate Helm --set paths against deploy/helm/bigquery-otel-collector/values.yaml.
	helmSetMatches := helmSetUsageRE.FindAllStringSubmatch(doc, -1)
	if len(helmSetMatches) == 0 {
		problems = append(problems, "docs/quickstart.md references no Helm --set values")
	}
	hasHelmLocation := false
	for _, m := range helmSetMatches {
		if m[1] == "bigquery.location" {
			hasHelmLocation = true
		}
		if !helmValuePathExists(in.helmValues, m[1]) {
			problems = append(problems, fmt.Sprintf("unknown Helm value %q not defined in deploy/helm/bigquery-otel-collector/values.yaml", m[1]))
		}
	}
	if !hasHelmLocation {
		problems = append(problems, "Helm install command must pass --set bigquery.location")
	}

	// 6. Validate CLI flags referenced for bq-otel-validate, bq-otel-testbench,
	//    and bq-quarantine-replay against their real main.go definitions, plus
	//    scoped checks for terraform chdir, bq-otel-validate, and smoke blocks.
	checkedTools := map[string]int{}
	hasTFInitChdir := false
	hasTFApplyChdir := false
	validateBlockFound := false
	smokeBlockCount := 0
	for _, b := range blocks {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		if cdDeployTerraform.MatchString(b.body) {
			problems = append(problems, "bash snippet uses `cd deploy/terraform`; use `terraform -chdir=deploy/terraform` so subsequent repo-root commands stay in the repo root")
		}
		if strings.Contains(b.body, "terraform -chdir=deploy/terraform init") {
			hasTFInitChdir = true
		}
		if strings.Contains(b.body, "terraform -chdir=deploy/terraform apply") {
			hasTFApplyChdir = true
		}
		if blockHasValidateInvocation(b.body) {
			validateBlockFound = true
			validateSection := b.precedingText + "\n" + b.body
			if !strings.Contains(validateSection, "bigquery.jobs.create") {
				problems = append(problems, "bq-otel-validate section must note bigquery.jobs.create requirement for view validation")
			}
			problems = append(problems, validateSharedValidateCommands(b)...)
			for _, sm := range validateSignalsArgRE.FindAllStringSubmatch(validateSection, -1) {
				var raw string
				switch {
				case strings.Contains(sm[0], `="`):
					raw = sm[1]
				case strings.Contains(sm[0], `='`):
					raw = sm[2]
				default:
					raw = strings.TrimRight(sm[3], ".,;:")
				}
				if _, err := validate.ParseSignals(raw); err != nil {
					problems = append(problems, fmt.Sprintf("invalid bq-otel-validate -signals=%q: %v", raw, err))
				}
			}
			switch {
			case !sectionAffirmativelyShowsSignalsLogsForStandalone(validateSection):
				problems = append(problems, "bq-otel-validate section must show -signals=logs for Track B / logs-only sandboxes")
			case !standaloneLogsOnlyScopeRE.MatchString(validateSection) || !textMentionsHelmThreeSignals(validateSection):
				problems = append(problems, "bq-otel-validate section must scope -signals=logs to standalone/Docker Compose logs-only deployments and note Helm wires traces, logs, and metrics")
			case sectionRecommendsSignalsLogsForHelm(validateSection):
				problems = append(problems, "bq-otel-validate section must not recommend -signals=logs for Helm (Helm always wires traces, logs, and metrics)")
			}
		}
		if strings.Contains(b.body, "curl ") && strings.Contains(b.body, "bq query ") {
			smokeBlockCount++
			problems = append(problems, validateSmokeSection(b)...)
		}

		activeTool := ""
		var logicalBuf strings.Builder
		flushCLICmd := func(fullCmd, inlineComment string) {
			foundAnyCLI := false
			for _, item := range splitSimpleShellStatementsWithOps(fullCmd) {
				stmt := stripLeadingShellControlPrefix(item.stmt)
				if stmt == "" {
					continue
				}
				tool, args, ok := findCLIInvocationWithMeta(splitQuickstartShellWordsWithMeta(stmt))
				if !ok {
					continue
				}
				foundAnyCLI = true
				activeTool = tool
				allowed, known := in.cliFlags[activeTool]
				if !known {
					problems = append(problems, fmt.Sprintf("unexpected CLI tool %q", activeTool))
					continue
				}
				for _, tok := range args {
					if tok == "--" {
						break
					}
					if !strings.HasPrefix(tok, "-") || len(tok) == 1 {
						continue
					}
					name := strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-")
					if k, _, hasEq := strings.Cut(name, "="); hasEq {
						name = k
					}
					if !cliFlagNameRE.MatchString(name) {
						continue
					}
					checkedTools[activeTool]++
					if !allowed[name] {
						problems = append(problems, fmt.Sprintf("unknown flag -%s for %s", name, activeTool))
					}
				}
				if inlineComment != "" {
					for _, fm := range cliFlagTokenRE.FindAllStringSubmatch(inlineComment, -1) {
						checkedTools[activeTool]++
						if !allowed[fm[1]] {
							problems = append(problems, fmt.Sprintf("unknown flag -%s for %s", fm[1], activeTool))
						}
					}
				}
			}
			if !foundAnyCLI {
				activeTool = ""
			}
		}
		heredocDelim := ""
		heredocStripTabs := false
		for _, line := range docsLines(b.body) {
			if heredocDelim != "" {
				checkLine := line
				if heredocStripTabs {
					checkLine = strings.TrimLeft(checkLine, "\t")
				}
				if checkLine == heredocDelim {
					heredocDelim = ""
					heredocStripTabs = false
				}
				continue
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				if logicalBuf.Len() > 0 {
					flushCLICmd(strings.TrimSpace(logicalBuf.String()), "")
					logicalBuf.Reset()
				}
				activeTool = ""
				continue
			}
			if logicalBuf.Len() == 0 && strings.HasPrefix(trimmed, "#") {
				if activeTool != "" {
					allowed := in.cliFlags[activeTool]
					for _, fm := range cliFlagTokenRE.FindAllStringSubmatch(trimmed, -1) {
						if !allowed[fm[1]] {
							problems = append(problems, fmt.Sprintf("unknown flag -%s in %s comment", fm[1], activeTool))
						} else {
							checkedTools[activeTool]++
						}
					}
				}
				continue
			}
			code, inlineComment := extractShellInlineComment(trimmed)
			if hm := heredocStartRE.FindStringSubmatch(code); hm != nil {
				heredocDelim = hm[2]
				heredocStripTabs = strings.HasPrefix(hm[0], "<<-")
			}
			if inlineComment == "" && strings.HasSuffix(code, `\`) {
				logicalBuf.WriteString(strings.TrimSuffix(code, `\`))
				logicalBuf.WriteByte(' ')
				continue
			}
			logicalBuf.WriteString(code)
			flushCLICmd(strings.TrimSpace(logicalBuf.String()), inlineComment)
			logicalBuf.Reset()
		}
		if logicalBuf.Len() > 0 {
			flushCLICmd(strings.TrimSpace(logicalBuf.String()), "")
			logicalBuf.Reset()
		}
	}
	if !hasTFInitChdir || !hasTFApplyChdir {
		problems = append(problems, "docs/quickstart.md Terraform bash block must use terraform -chdir=deploy/terraform init and apply")
	}
	if !validateBlockFound {
		problems = append(problems, "docs/quickstart.md missing bq-otel-validate bash block")
	}
	if smokeBlockCount != 1 {
		problems = append(problems, fmt.Sprintf("docs/quickstart.md has %d smoke bash blocks (curl + bq query), want 1", smokeBlockCount))
	}
	for tool := range in.cliFlags {
		if checkedTools[tool] == 0 {
			problems = append(problems, fmt.Sprintf("docs/quickstart.md references no flags for %s", tool))
		}
	}

	checksMatches := validateChecksArg.FindAllStringSubmatch(doc, -1)
	if len(checksMatches) == 0 {
		problems = append(problems, "docs/quickstart.md must document -checks=schema,iam,storage-write for auto_create without companion views")
	}
	for _, m := range checksMatches {
		if _, err := validate.ParseCategories(m[1]); err != nil {
			problems = append(problems, fmt.Sprintf("invalid bq-otel-validate -checks=%s: %v", m[1], err))
		}
	}

	// 7. Verify exporter config keys cited in prose exist in bigqueryexporter.Config.
	for _, key := range []string{
		"auto_create.dataset",
		"auto_create.tables",
		"auto_create.companion_views",
		"auto_create.allow_unprunable_views",
		"auto_create.search_indexes",
		"offload.enabled",
		"offload.bucket",
		"logs.synthesize_insert_id",
	} {
		if !in.exporterKeys[key] {
			problems = append(problems, fmt.Sprintf("exporter key %q no longer exists in bigqueryexporter.Config", key))
		}
		if !strings.Contains(doc, key) {
			problems = append(problems, fmt.Sprintf("docs/quickstart.md missing expected exporter config key %q", key))
		}
	}

	// 8. Scoped semantic checks on key walkthrough bullets (resilient to ordinary prose edits).
	if !strings.Contains(doc, "make collector-check") {
		problems = append(problems, `docs/quickstart.md missing "make collector-check" source build option`)
	}
	autoCreateBullet := findBulletContaining(prose, "auto_create.dataset")
	if autoCreateBullet == "" {
		problems = append(problems, "docs/quickstart.md missing auto_create shortcut bullet")
	} else {
		for _, perm := range []string{
			"bigquery.datasets.get",
			"bigquery.tables.get",
			"bigquery.tables.updateData",
			"bigquery.datasets.create",
			"bigquery.tables.create",
			"-checks=schema,iam,storage-write",
		} {
			if !strings.Contains(autoCreateBullet, perm) {
				problems = append(problems, fmt.Sprintf("auto_create shortcut bullet missing %q", perm))
			}
		}
	}

	offloadBullet := findBulletContaining(prose, "offload_bucket")
	if offloadBullet == "" {
		problems = append(problems, "docs/quickstart.md missing GCS offload bullet")
	} else {
		if !strings.Contains(offloadBullet, "offload.bucket") {
			problems = append(problems, "GCS offload bullet must document setting offload.bucket in the Collector YAML")
		}
		if !bucketPreexistRE.MatchString(offloadBullet) {
			problems = append(problems, "GCS offload bullet must indicate the GCS bucket must exist before running Terraform")
		}
	}

	gkeBullet := findBulletContaining(doc, "deploy/helm/bigquery-otel-collector")
	if gkeBullet == "" {
		problems = append(problems, "docs/quickstart.md missing Kubernetes / GKE Helm bullet")
	} else if !strings.Contains(gkeBullet, "(deployment-models.md#workload-identity-federation-gke)") {
		problems = append(problems, "GKE Helm bullet must link to deployment-models.md#workload-identity-federation-gke")
	}

	wantSAID, tfSAProblems := extractTerraformServiceAccountID(doc, in.repoRoot, in.tfDefaultServiceAccountID)
	problems = append(problems, tfSAProblems...)
	helmReleaseName, helmNamespace, helmServiceAccountName, helmProblems := extractHelmInstallTarget(doc, in.repoRoot, in.tfDefaultServiceAccountID)
	problems = append(problems, helmProblems...)
	guideEnv := collectGuideShellEnvBeforeGKEBinding(doc)
	gkeBindingCount := 0
	for _, b := range blocks {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		if !strings.Contains(b.body, "gcloud iam service-accounts add-iam-policy-binding") {
			continue
		}
		gkeBindingCount++
		problems = append(problems, validateGKEBindingFenceWithEnv(tb, b, wantSAID, helmReleaseName, helmNamespace, helmServiceAccountName, in.helmKSASuffix, guideEnv)...)
	}
	if gkeBindingCount != 1 {
		problems = append(problems, fmt.Sprintf("docs/quickstart.md has %d GKE Workload Identity gcloud binding blocks, want 1", gkeBindingCount))
	}

	composeBullet := findBulletContaining(doc, "example/docker-compose.yml")
	if composeBullet == "" {
		problems = append(problems, "docs/quickstart.md missing Docker Compose bullet")
	} else {
		hasComposeUp, detached := composeUpRunsDetached(composeBullet)
		if !hasComposeUp {
			problems = append(problems, "Docker Compose bullet missing docker compose up command")
		} else if !detached && !strings.Contains(composeBullet, "foreground") && !strings.Contains(composeBullet, "second shell") {
			problems = append(problems, "Docker Compose bullet must note that compose up runs in the foreground (use a second shell or -d)")
		}
	}

	return problems
}

// hasTrailingUnescapedBackslash reports whether rawLine ends with an odd number
// of literal `\` characters with NO trailing whitespace after them (in POSIX
// shell, `\ ` escapes the space and does NOT continue the line).
func hasTrailingUnescapedBackslash(rawLine string) bool {
	bs := 0
	for i := len(rawLine) - 1; i >= 0 && rawLine[i] == '\\'; i-- {
		bs++
	}
	return bs%2 == 1
}

// needsShellGuardContinuation reports whether cmd is an incomplete shell
// conditional guard that continues onto the next line (either an unclosed
// `[[ ...` expression or a conditional line ending in unquoted `&&` / `||`).
func needsShellGuardContinuation(cmd string) bool {
	code, _ := extractShellInlineComment(cmd)
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return false
	}
	inSingle := false
	inDouble := false
	escaped := false
	doubleBracketDepth := 0
	isWordBoundaryBefore := func(idx int) bool {
		if idx == 0 {
			return true
		}
		p := trimmed[idx-1]
		return p == ' ' || p == '\t' || p == ';' || p == '&' || p == '|' || p == '(' || p == '!'
	}
	isWordBoundaryAfter := func(idx int) bool {
		if idx >= len(trimmed) {
			return true
		}
		n := trimmed[idx]
		return n == ' ' || n == '\t' || n == ';' || n == '&' || n == '|' || n == '#' || n == ')'
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '[':
			if i+1 < len(trimmed) && trimmed[i+1] == '[' && isWordBoundaryBefore(i) && isWordBoundaryAfter(i+2) {
				doubleBracketDepth++
				i++
			}
		case ']':
			if doubleBracketDepth > 0 && i+1 < len(trimmed) && trimmed[i+1] == ']' && isWordBoundaryAfter(i+2) && (i == 0 || trimmed[i-1] == ' ' || trimmed[i-1] == '\t' || trimmed[i-1] == ')') {
				doubleBracketDepth--
				i++
			}
		}
	}
	if inSingle || inDouble {
		return false
	}
	endsLogicalOp := strings.HasSuffix(trimmed, "&&") || strings.HasSuffix(trimmed, "||")
	if doubleBracketDepth > 0 && endsLogicalOp {
		return true
	}
	if endsLogicalOp {
		check := trimmed
		for strings.HasPrefix(check, "!") && len(check) > 1 && (check[1] == ' ' || check[1] == '\t') {
			check = strings.TrimLeft(check[1:], " \t")
		}
		if strings.HasPrefix(check, "if ") || strings.HasPrefix(check, "elif ") ||
			strings.HasPrefix(check, "[[ ") || strings.HasPrefix(check, "[ ") || strings.HasPrefix(check, "test ") {
			return true
		}
	}
	return false
}

// logicalShellCommands joins explicit trailing-backslash line continuations and
// multi-line shell conditional guards ending in `&&` / `||` inside a shell
// fence (skipping heredoc bodies so payload lines inside `<<EOF` / `<<'EOF'` /
// `<<"EOF"` are never misparsed as shell commands), while never stitching an
// accidentally broken command line wrap (or trailing space after `\`).
func logicalShellCommands(body string) []string {
	lines := docsLines(body)
	var out []string
	heredocDelim := ""
	heredocStripTabs := false
	for i := 0; i < len(lines); i++ {
		if heredocDelim != "" {
			candidate := lines[i]
			if heredocStripTabs {
				candidate = strings.TrimLeft(candidate, "\t")
			}
			if candidate == heredocDelim {
				heredocDelim = ""
				heredocStripTabs = false
			}
			continue
		}
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		cmd := strings.TrimLeft(lines[i], " \t")
		for i+1 < len(lines) {
			if hasTrailingUnescapedBackslash(cmd) {
				cmd = strings.TrimRight(cmd[:len(cmd)-1], " \t") + " " + strings.TrimLeft(lines[i+1], " \t")
				i++
				continue
			}
			if needsShellGuardContinuation(cmd) {
				next := i + 1
				for next < len(lines) {
					nt := strings.TrimSpace(lines[next])
					if nt == "" || strings.HasPrefix(nt, "#") {
						next++
						continue
					}
					break
				}
				if next < len(lines) {
					cmd = strings.TrimSpace(cmd) + " " + strings.TrimLeft(lines[next], " \t")
					i = next
					continue
				}
			}
			break
		}
		cmd = strings.TrimSpace(cmd)
		out = append(out, cmd)
		code, _ := extractShellInlineComment(cmd)
		if delim, st, ok := extractUnquotedHeredoc(code); ok {
			heredocDelim = delim
			heredocStripTabs = st
		}
	}
	return out
}

// splitSimpleShellStatements splits a logical shell line on unquoted statement
// operators (`;`, `&&`, `||`, `|`) and stops at an unquoted `#` comment so
// attached operators such as `up --build|| ls -d .` separate cleanly.
func splitSimpleShellStatements(cmd string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inDouble = false
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\\':
			escaped = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '#':
			if i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == ';' || cmd[i-1] == '&' || cmd[i-1] == '|' {
				flush()
				return out
			}
			cur.WriteByte(c)
		case ';':
			flush()
		case '|':
			flush()
			if i+1 < len(cmd) && cmd[i+1] == '|' {
				i++
			}
		case '&':
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				flush()
				i++
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

// setComposeUpDetachFlag rewrites the `docker compose ... up` command in doc
// to either foreground (`flag == ""`) or detached (`flag == "-d"` / `"--detach"`),
// stripping any existing `-d` / `--detach` / `--detach=true` token on the `up`
// command regardless of whether it appeared before or after `--build`. Inline
// `# ...` comments are split off before matching `up` so words like `# bring
// services up` never hijack the rewrite.
func setComposeUpDetachFlag(doc, flag string) string {
	lines := strings.Split(doc, "\n")
	for idx, line := range lines {
		code, rawComment := splitShellLineComment(line)
		m := composeUpSubcmdRE.FindStringSubmatch(code)
		if m == nil {
			continue
		}
		prefix, rest := m[1], m[2]
		cmdTail := rest
		afterCmd := ""
		inSingle, inDouble, escaped := false, false, false
		for i := 0; i < len(rest); i++ {
			c := rest[i]
			if escaped {
				escaped = false
				continue
			}
			if inSingle {
				if c == '\'' {
					inSingle = false
				}
				continue
			}
			if inDouble {
				switch c {
				case '\\':
					escaped = true
				case '"':
					inDouble = false
				}
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case ';', '|':
				cmdTail = rest[:i]
				afterCmd = rest[i:]
				i = len(rest)
			case '&':
				if i+1 < len(rest) && rest[i+1] == '&' {
					cmdTail = rest[:i]
					afterCmd = rest[i:]
					i = len(rest)
				}
			}
		}
		var kept []string
		for _, tok := range strings.Fields(cmdTail) {
			if tok == "-d" || tok == "--detach" || tok == "--detach=true" {
				continue
			}
			kept = append(kept, tok)
		}
		var out strings.Builder
		out.WriteString(prefix)
		if flag != "" {
			out.WriteByte(' ')
			out.WriteString(flag)
		}
		for _, tok := range kept {
			out.WriteByte(' ')
			out.WriteString(tok)
		}
		out.WriteString(afterCmd)
		out.WriteString(rawComment)
		lines[idx] = out.String()
	}
	return strings.Join(lines, "\n")
}

// appendSuffixToComposeUpLine appends a shell suffix (such as `; echo -d`) to
// the `docker compose ... up` command's code portion before any trailing `#`
// comment.
func appendSuffixToComposeUpLine(doc, suffix string) string {
	lines := strings.Split(doc, "\n")
	for idx, line := range lines {
		code, rawComment := splitShellLineComment(line)
		if composeUpSubcmdRE.MatchString(code) {
			lines[idx] = code + suffix + rawComment
		}
	}
	return strings.Join(lines, "\n")
}

// resolveSimpleShellVarRef resolves a standalone `$VAR` / `${VAR}` reference
// against vars, returning the resolved value (or original string if unresolved)
// and whether the resolved value came from an unexpanded literal variable
// (such as a single-quoted `'$BQ_SA'` or escaped `"\$BQ_SA"` assignment).
func resolveSimpleShellVarRef(val string, vars map[string]string, unexpandedVars map[string]bool) (string, bool) {
	trimmed := strings.TrimSpace(val)
	if !strings.HasPrefix(trimmed, "$") {
		return trimmed, false
	}
	name := ""
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") && len(trimmed) > 3 {
		name = trimmed[2 : len(trimmed)-1]
	} else if len(trimmed) > 1 && !strings.ContainsAny(trimmed[1:], "{}$/ \t") {
		name = trimmed[1:]
	}
	if name != "" {
		if resolved, ok := vars[name]; ok && resolved != "" {
			return resolved, unexpandedVars[name]
		}
	}
	return trimmed, false
}

func resolveRepoFilePath(repoRoot, rawPath string) (string, bool) {
	if repoRoot == "" || rawPath == "" || filepath.IsAbs(rawPath) || strings.ContainsAny(rawPath, "$`") {
		return "", false
	}
	cleanRoot := filepath.Clean(repoRoot)
	candidate := filepath.Clean(filepath.Join(cleanRoot, rawPath))
	rel, err := filepath.Rel(cleanRoot, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return candidate, true
}

func stripHCLBlockComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inString := false
	escaped := false
	inBlockComment := false
	for i := 0; i < len(src); i++ {
		if inBlockComment {
			if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlockComment = false
				i++
			} else if src[i] == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		c := src[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if inString {
			b.WriteByte(c)
			switch c {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			inBlockComment = true
			i++
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// parseHCLServiceAccountID parses all active `service_account_id = ...`
// assignments in HCL text, returning the last literal string value when every
// assignment is a non-empty literal quoted string without `${` interpolation,
// or ok=false (fail closed) if any assignment is empty or non-literal.
func parseHCLServiceAccountID(hclText string) (saID string, found bool, ok bool) {
	cleaned := stripHCLBlockComments(docsNormalizeEOL(hclText))
	matches := tfHCLServiceAccountIDAssignRE.FindAllStringSubmatch(cleaned, -1)
	if len(matches) == 0 {
		return "", false, true
	}
	var last string
	for _, m := range matches {
		rhs := strings.TrimSpace(m[1])
		lit := tfHCLQuotedLiteralRE.FindStringSubmatch(rhs)
		if lit == nil {
			return "", false, false
		}
		val := strings.TrimSpace(lit[1])
		if val == "" || strings.Contains(val, "${") {
			return "", false, false
		}
		last = val
	}
	return last, true, true
}

func readTerraformVarFileServiceAccountID(repoRoot, chdir, varFilePath string) (saID string, found bool, ok bool) {
	if varFilePath == "" || filepath.IsAbs(varFilePath) || strings.ContainsAny(varFilePath, "$`") {
		return "", false, false
	}
	// Terraform resolves relative -var-file paths strictly against the effective
	// working directory (`-chdir` if specified, otherwise the repo root) with no
	// fallback to the repo root when `-chdir` is set.
	relPath := varFilePath
	if chdir != "" {
		relPath = filepath.Join(chdir, varFilePath)
	}
	absPath, valid := resolveRepoFilePath(repoRoot, relPath)
	if !valid {
		return "", false, false
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return "", false, false
	}
	if strings.HasSuffix(strings.ToLower(absPath), ".json") {
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return "", false, false
		}
		if v, exists := parsed["service_account_id"]; exists {
			s, isStr := v.(string)
			if !isStr {
				return "", false, false
			}
			trimmed := strings.TrimSpace(s)
			if trimmed == "" || strings.Contains(trimmed, "${") {
				return "", false, false
			}
			return trimmed, true, true
		}
		return "", false, true
	}
	return parseHCLServiceAccountID(string(raw))
}

// extractTerraformServiceAccountID derives the GCP service account ID configured
// in the guide's primary Section 1 Terraform apply command (`-var="service_account_id=..."` /
// `-var service_account_id=...`), `-var-file=...`, `TF_VAR_service_account_id`,
// or Terraform/tfvars fenced block, resolving shell variables assigned in the
// block and falling back to defaultSAID (from deploy/terraform/variables.tf)
// when unset. Follows Terraform variable precedence (CLI `-var` / `-var-file`
// evaluated strictly left-to-right > tfvars block > `TF_VAR_service_account_id`
// > module default), resolves relative `-var-file` paths once against the
// effective working directory (`-chdir` when set, otherwise the repo root) with
// no cross-directory fallback, and fails
// closed when an override path (external/non-literal `-var-file` or unresolved
// shell variable other than `$BQ_SA`/`${BQ_SA}`) cannot be statically determined.
func extractTerraformServiceAccountID(doc, repoRoot, defaultSAID string) (string, []string) {
	var problems []string
	hclSAID := ""
	hclUnresolved := false
	tfEnvSAID := ""
	tfEnvSingleQuoted := false
	cliOverrideSAID := ""
	cliOverrideSource := ""
	unresolvedVarFile := ""
	unresolvedVarReason := ""
	foundPrimaryApply := false
	shellVars := map[string]string{}
	singleQuotedShellVars := map[string]bool{}
	exportedVars := map[string]bool{}

	type tfCLIOverride struct {
		isFile          bool
		value           string
		singleQuotedVar bool
	}

	for _, b := range extractFencedBlocks(doc) {
		switch b.lang {
		case "hcl", "terraform", "tfvars":
			sa, found, ok := parseHCLServiceAccountID(b.body)
			if !ok {
				hclUnresolved = true
			} else if found {
				hclSAID = sa
				hclUnresolved = false
			}
		case "bash", "sh":
			if foundPrimaryApply {
				continue
			}
			for _, cmd := range logicalShellCommands(b.body) {
				for _, stmt := range splitSimpleShellStatements(cmd) {
					metaWords := splitQuickstartShellWordsWithMeta(stmt)
					if len(metaWords) == 0 {
						continue
					}
					if metaWords[0].text == "export" {
						unexport := false
						for _, arg := range metaWords[1:] {
							if strings.HasPrefix(arg.text, "-") {
								if strings.Contains(arg.text[1:], "n") {
									unexport = true
								}
								continue
							}
							if k, v, ok := strings.Cut(arg.text, "="); ok && k != "" {
								val := v
								unexpanded := arg.singleQuotedVar
								if !unexpanded {
									val, unexpanded = resolveSimpleShellVarRef(v, shellVars, singleQuotedShellVars)
								}
								shellVars[k] = val
								singleQuotedShellVars[k] = unexpanded
								if unexport {
									delete(exportedVars, k)
									if k == "TF_VAR_service_account_id" {
										tfEnvSAID = ""
										tfEnvSingleQuoted = false
									}
								} else {
									exportedVars[k] = true
									if k == "TF_VAR_service_account_id" {
										tfEnvSAID = val
										tfEnvSingleQuoted = unexpanded
									}
								}
							} else if arg.text != "" {
								if unexport {
									delete(exportedVars, arg.text)
									if arg.text == "TF_VAR_service_account_id" {
										tfEnvSAID = ""
										tfEnvSingleQuoted = false
									}
								} else {
									exportedVars[arg.text] = true
									if arg.text == "TF_VAR_service_account_id" {
										tfEnvSAID = shellVars[arg.text]
										tfEnvSingleQuoted = singleQuotedShellVars[arg.text]
									}
								}
							}
						}
						continue
					}
					if metaWords[0].text == "unset" {
						for _, arg := range metaWords[1:] {
							if strings.HasPrefix(arg.text, "-") || arg.text == "" {
								continue
							}
							delete(shellVars, arg.text)
							delete(singleQuotedShellVars, arg.text)
							delete(exportedVars, arg.text)
							if arg.text == "TF_VAR_service_account_id" {
								tfEnvSAID = ""
								tfEnvSingleQuoted = false
							}
						}
						continue
					}
					inlineVars := map[string]string{}
					inlineSingleQuoted := map[string]bool{}
					idx := 0
					for idx < len(metaWords) && strings.Contains(metaWords[idx].text, "=") && !strings.HasPrefix(metaWords[idx].text, "-") {
						if k, v, ok := strings.Cut(metaWords[idx].text, "="); ok && k != "" {
							val := v
							unexpanded := metaWords[idx].singleQuotedVar
							if !unexpanded {
								val, unexpanded = resolveSimpleShellVarRef(v, shellVars, singleQuotedShellVars)
							}
							inlineVars[k] = val
							inlineSingleQuoted[k] = unexpanded
						}
						idx++
					}
					if idx >= len(metaWords) {
						// Standalone shell-local assignment (e.g. `BQ_SA=foo`); only
						// updates TF_VAR_service_account_id if already exported.
						for k, v := range inlineVars {
							shellVars[k] = v
							singleQuotedShellVars[k] = inlineSingleQuoted[k]
							if k == "TF_VAR_service_account_id" && exportedVars[k] {
								tfEnvSAID = v
								tfEnvSingleQuoted = inlineSingleQuoted[k]
							}
						}
						continue
					}
					if metaWords[idx].text != "terraform" {
						continue
					}
					stmtVars := make(map[string]string, len(shellVars)+len(inlineVars))
					stmtUnexpandedVars := make(map[string]bool, len(singleQuotedShellVars)+len(inlineSingleQuoted))
					for k, v := range shellVars {
						stmtVars[k] = v
					}
					for k, v := range singleQuotedShellVars {
						stmtUnexpandedVars[k] = v
					}
					for k, v := range inlineVars {
						stmtVars[k] = v
					}
					for k, v := range inlineSingleQuoted {
						stmtUnexpandedVars[k] = v
					}
					isApply := false
					chdir := ""
					var cliOverrides []tfCLIOverride
					for i := idx + 1; i < len(metaWords); i++ {
						mt := metaWords[i]
						tok := mt.text
						if tok == "--" {
							break
						}
						switch {
						case tok == "apply":
							isApply = true
						case strings.HasPrefix(tok, "-chdir="):
							v := strings.TrimPrefix(tok, "-chdir=")
							if !mt.singleQuotedVar {
								v, _ = resolveSimpleShellVarRef(v, stmtVars, stmtUnexpandedVars)
							}
							chdir = v
						case strings.HasPrefix(tok, "--chdir="):
							v := strings.TrimPrefix(tok, "--chdir=")
							if !mt.singleQuotedVar {
								v, _ = resolveSimpleShellVarRef(v, stmtVars, stmtUnexpandedVars)
							}
							chdir = v
						case (tok == "-chdir" || tok == "--chdir") && i+1 < len(metaWords):
							nextMT := metaWords[i+1]
							v := nextMT.text
							if !nextMT.singleQuotedVar {
								v, _ = resolveSimpleShellVarRef(v, stmtVars, stmtUnexpandedVars)
							}
							chdir = v
							i++
						case strings.HasPrefix(tok, "-var="):
							cliOverrides = append(cliOverrides, tfCLIOverride{value: strings.TrimPrefix(tok, "-var="), singleQuotedVar: mt.singleQuotedVar})
						case strings.HasPrefix(tok, "--var="):
							cliOverrides = append(cliOverrides, tfCLIOverride{value: strings.TrimPrefix(tok, "--var="), singleQuotedVar: mt.singleQuotedVar})
						case (tok == "-var" || tok == "--var") && i+1 < len(metaWords):
							nextMT := metaWords[i+1]
							cliOverrides = append(cliOverrides, tfCLIOverride{value: nextMT.text, singleQuotedVar: nextMT.singleQuotedVar})
							i++
						case strings.HasPrefix(tok, "-var-file="):
							cliOverrides = append(cliOverrides, tfCLIOverride{isFile: true, value: strings.TrimPrefix(tok, "-var-file="), singleQuotedVar: mt.singleQuotedVar})
						case strings.HasPrefix(tok, "--var-file="):
							cliOverrides = append(cliOverrides, tfCLIOverride{isFile: true, value: strings.TrimPrefix(tok, "--var-file="), singleQuotedVar: mt.singleQuotedVar})
						case (tok == "-var-file" || tok == "--var-file") && i+1 < len(metaWords):
							nextMT := metaWords[i+1]
							cliOverrides = append(cliOverrides, tfCLIOverride{isFile: true, value: nextMT.text, singleQuotedVar: nextMT.singleQuotedVar})
							i++
						}
					}
					if !isApply {
						continue
					}
					foundPrimaryApply = true
					if v, ok := inlineVars["TF_VAR_service_account_id"]; ok {
						tfEnvSAID = v
						tfEnvSingleQuoted = inlineSingleQuoted["TF_VAR_service_account_id"]
					}
					// Evaluate -var and -var-file strictly left-to-right per Terraform CLI precedence.
					for _, ov := range cliOverrides {
						if ov.isFile {
							if ov.singleQuotedVar {
								unresolvedVarReason = fmt.Sprintf("Terraform -var-file wraps shell variable expansion in single quotes or escaped '\\$': %q", ov.value)
								unresolvedVarFile = ""
								continue
							}
							vfResolved, vfUnexp := resolveSimpleShellVarRef(ov.value, stmtVars, stmtUnexpandedVars)
							if vfUnexp {
								unresolvedVarReason = fmt.Sprintf("Terraform -var-file references unexpanded shell variable literal: %q", vfResolved)
								unresolvedVarFile = ""
								continue
							}
							sa, found, ok := readTerraformVarFileServiceAccountID(repoRoot, chdir, vfResolved)
							if !ok {
								unresolvedVarFile = vfResolved
								unresolvedVarReason = ""
								continue
							}
							if found {
								cliOverrideSAID = sa
								cliOverrideSource = "-var-file"
								unresolvedVarFile = ""
								unresolvedVarReason = ""
							}
							continue
						}
						k, v, ok := strings.Cut(ov.value, "=")
						if !ok || strings.TrimSpace(k) != "service_account_id" {
							continue
						}
						if ov.singleQuotedVar {
							unresolvedVarReason = fmt.Sprintf("Terraform -var service_account_id wraps shell variable expansion in single quotes or escaped '\\$': %q", ov.value)
							unresolvedVarFile = ""
							continue
						}
						v, vUnexp := resolveSimpleShellVarRef(v, stmtVars, stmtUnexpandedVars)
						if vUnexp {
							unresolvedVarReason = fmt.Sprintf("Terraform -var service_account_id references unexpanded shell variable literal: %q", v)
							unresolvedVarFile = ""
							continue
						}
						if v == "" {
							unresolvedVarReason = "Terraform -var service_account_id assignment is empty; cannot verify GCP service account identity"
							unresolvedVarFile = ""
							continue
						}
						cliOverrideSAID = v
						cliOverrideSource = "-var"
						unresolvedVarFile = ""
						unresolvedVarReason = ""
					}
					break
				}
				if foundPrimaryApply {
					break
				}
			}
		}
	}

	checkResolvedSAID := func(source, val string) {
		if strings.ContainsAny(val, "$`") && val != "$BQ_SA" && val != "${BQ_SA}" {
			problems = append(problems, fmt.Sprintf("cannot statically determine Terraform service_account_id from %s value %q", source, val))
		}
	}
	if unresolvedVarReason != "" {
		problems = append(problems, unresolvedVarReason)
		return defaultSAID, problems
	}
	if unresolvedVarFile != "" {
		problems = append(problems, fmt.Sprintf("Terraform apply passes external or non-literal -var-file=%q without a subsequent -var service_account_id=... override; cannot statically determine GCP service account identity", unresolvedVarFile))
		return defaultSAID, problems
	}
	if cliOverrideSAID != "" {
		checkResolvedSAID(cliOverrideSource, cliOverrideSAID)
		return cliOverrideSAID, problems
	}
	if hclUnresolved {
		problems = append(problems, "Terraform tfvars block sets non-literal or empty service_account_id without a CLI override; cannot statically determine GCP service account identity")
		return defaultSAID, problems
	}
	if hclSAID != "" {
		checkResolvedSAID("tfvars", hclSAID)
		return hclSAID, problems
	}
	if tfEnvSingleQuoted {
		problems = append(problems, fmt.Sprintf("Terraform TF_VAR_service_account_id wraps shell variable expansion in single quotes (variables do not expand inside '...'): %q", tfEnvSAID))
		return defaultSAID, problems
	}
	if tfEnvSAID != "" {
		checkResolvedSAID("TF_VAR_service_account_id", tfEnvSAID)
		return tfEnvSAID, problems
	}
	return defaultSAID, problems
}

// reverseHelmThreeSignalsOrder reverses the order of any 3-signal Helm list
// (`always renders/wires <x>, <y>, and <z>` -> `<z>, <y>, and <x>`). Because
// x != z for every permutation of {traces, logs, metrics}, this transform is
// fixed-point-free and strictly self-inverse across all 6 signal permutations.
func reverseHelmThreeSignalsOrder(s string) string {
	return helmThreeSignalsListRE.ReplaceAllStringFunc(s, func(match string) string {
		m := helmThreeSignalsListRE.FindStringSubmatch(match)
		if m == nil {
			return match
		}
		return m[1] + m[2] + m[10] + m[4] + ", " + m[5] + m[6] + m[7] + m[8] + m[9] + m[3] + m[11]
	})
}

// rewriteHelmThreeSignalsOrder rewrites every 3-signal Helm list in s to the
// exact permutation (s1, s2, s3) while preserving surrounding phrasing and backticks.
func rewriteHelmThreeSignalsOrder(s, s1, s2, s3 string) string {
	return helmThreeSignalsListRE.ReplaceAllStringFunc(s, func(match string) string {
		m := helmThreeSignalsListRE.FindStringSubmatch(match)
		if m == nil {
			return match
		}
		return m[1] + m[2] + s1 + m[4] + ", " + m[5] + s2 + m[7] + m[8] + m[9] + s3 + m[11]
	})
}

func composeUpRunsDetached(composeBullet string) (hasUp bool, detached bool) {
	for _, b := range extractFencedBlocks(composeBullet) {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		for _, logicalCmd := range logicalShellCommands(b.body) {
			for _, stmt := range splitSimpleShellStatements(logicalCmd) {
				if !dockerComposeUpCmdRE.MatchString(stmt) {
					continue
				}
				fields := strings.Fields(stmt)
				upIdx := -1
				for i, tok := range fields {
					if tok == "up" {
						upIdx = i
						break
					}
				}
				if upIdx < 0 {
					continue
				}
				hasUp = true
				for _, tok := range fields[upIdx+1:] {
					if tok == "-d" || tok == "--detach" || tok == "--detach=true" {
						return true, true
					}
				}
			}
		}
	}
	return hasUp, false
}

func readRecordedInvocations(recDir, prefix string) ([]recordedInvocation, error) {
	var out []recordedInvocation
	for i := 1; ; i++ {
		argsPath := filepath.Join(recDir, prefix+"_"+strconv.Itoa(i)+".args")
		rawArgs, err := os.ReadFile(argsPath)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", argsPath, err)
		}
		rawArgs = bytes.TrimSuffix(rawArgs, []byte{0})
		var args []string
		if len(rawArgs) > 0 {
			for part := range bytes.SplitSeq(rawArgs, []byte{0}) {
				args = append(args, string(part))
			}
		}
		body := ""
		if rawBody, err := os.ReadFile(filepath.Join(recDir, prefix+"_"+strconv.Itoa(i)+".body")); err == nil {
			body = string(rawBody)
		}
		out = append(out, recordedInvocation{args: args, body: body})
	}
	return out, nil
}

func runGKEBindingFence(tb testing.TB, lang, script string, envVars []string) ([]recordedInvocation, error) {
	tb.Helper()
	recDir, err := os.MkdirTemp("", "repocheck-gke-*")
	if err != nil {
		return nil, fmt.Errorf("creating temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(recDir) }()

	homeDir, err := os.MkdirTemp("", "repocheck-gke-home-*")
	if err != nil {
		return nil, fmt.Errorf("creating home dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(homeDir) }()

	emptyBinDir, err := os.MkdirTemp("", "repocheck-gke-empty-path-*")
	if err != nil {
		return nil, fmt.Errorf("creating empty PATH dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(emptyBinDir) }()

	// Define gcloud as an inline shell function (noexec-safe) recording full
	// NUL-delimited argv for every invocation, and run with an empty PATH so
	// unstubbed external host binaries (e.g. kubectl) can never execute.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var wrappedScript string
	var cmd *exec.Cmd
	if lang == "sh" {
		wrappedScript = `
set -eu
readonly PATH HOME GKE_REC_DIR
gcloud() {
  _gke_n=1
  while [ -e "$GKE_REC_DIR/gcloud_${_gke_n}.args" ]; do _gke_n=$((_gke_n + 1)); done
  printf '%s\0' "$@" > "$GKE_REC_DIR/gcloud_${_gke_n}.args"
}
` + script
		cmd = newBoundedCommand(ctx, "sh", "-c", wrappedScript)
	} else {
		wrappedScript = `
set -euo pipefail
readonly PATH HOME GKE_REC_DIR
gcloud() {
  local n=1
  while [ -e "$GKE_REC_DIR/gcloud_${n}.args" ]; do n=$((n + 1)); done
  printf '%s\0' "$@" > "$GKE_REC_DIR/gcloud_${n}.args"
}
` + script
		cmd = newBoundedBashCommand(ctx, "--noprofile", "--norc", "-c", wrappedScript)
	}
	// Filter out runner-owned keys (`PATH`, `HOME`, `GKE_REC_DIR`) from caller
	// envVars so a guide setting `PATH=...` or `HOME=...` can never override the
	// runner's private hermetic sandbox environment.
	env := make([]string, 0, len(envVars)+3)
	for _, kv := range envVars {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "PATH" || k == "HOME" || k == "GKE_REC_DIR" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"PATH="+emptyBinDir,
		"HOME="+homeDir,
		"GKE_REC_DIR="+recDir,
	)
	cmd.Env = env
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		// A deadline, cancellation, or exec.ErrWaitDelay is a harness failure;
		// it must fail the test instead of reading as a fail-closed rejection.
		failIfBoundedCommandTimedOut(ctx, tb, "GKE binding script", runErr, out)
		return nil, fmt.Errorf("GKE binding script failed: %w\noutput:\n%s", runErr, string(out))
	}
	return readRecordedInvocations(recDir, "gcloud")
}

// extractAllCLIFlagValues returns every value supplied for flagName in args
// (both `--flag=val` and `--flag val` forms), stopping at `--` and recording an
// empty string if a trailing flag is missing its argument.
func extractAllCLIFlagValues(args []string, flagName string) []string {
	prefix := flagName + "="
	var vals []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		if val, ok := strings.CutPrefix(args[i], prefix); ok {
			vals = append(vals, val)
			continue
		}
		if args[i] == flagName {
			if i+1 < len(args) {
				vals = append(vals, args[i+1])
				i++
			} else {
				vals = append(vals, "")
			}
		}
	}
	return vals
}

var (
	gcloudBindingValueFlags = []string{
		"--role", "--member", "--condition", "--condition-from-file",
		"--account", "--billing-project", "--configuration", "--filter",
		"--flags-file", "--flatten", "--format", "--impersonate-service-account",
		"--limit", "--page-size", "--project", "--sort-by", "--trace-token",
		"--verbosity",
	}
	helmInstallValueFlags = map[string]bool{
		"-n": true, "--namespace": true,
		"-f": true, "--values": true,
		"--set": true, "--set-string": true, "--set-file": true, "--set-json": true, "--set-literal": true,
		"--version": true, "--repo": true, "--timeout": true, "--description": true,
		"-o": true, "--output": true,
		"--kubeconfig": true, "--kube-context": true, "--kube-apiserver": true,
		"--kube-as-user": true, "--kube-as-group": true, "--kube-ca-file": true,
		"--kube-tls-server-name": true, "--kube-token": true,
		"--post-renderer": true, "--post-renderer-args": true,
		"--ca-file": true, "--cert-file": true, "--key-file": true, "--keyring": true,
		"--username": true, "--password": true,
		"--burst-limit": true, "--qps": true,
		"--registry-config": true, "--repository-cache": true, "--repository-config": true,
		"--history-max": true, "--labels": true,
	}
)

func extractPositionalArgs(args []string, valueFlags ...string) []string {
	isValueFlag := make(map[string]bool, len(valueFlags))
	for _, f := range valueFlags {
		isValueFlag[f] = true
	}
	var pos []string
	endFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endFlags {
			if a == "--" {
				endFlags = true
				continue
			}
			if isValueFlag[a] && i+1 < len(args) {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
		}
		pos = append(pos, a)
	}
	return pos
}

// extractHelmSetServiceAccountName parses Helm `--set` / `--set-string` /
// `--set-literal` assignments (splitting on unescaped commas outside `{...}`
// when literal is false) and returns the final `serviceAccount.name` value if
// present.
func extractHelmSetServiceAccountName(expr string, literal bool) (string, bool) {
	var parts []string
	if literal {
		parts = []string{expr}
	} else {
		var cur strings.Builder
		braceDepth := 0
		escaped := false
		for i := 0; i < len(expr); i++ {
			c := expr[i]
			if escaped {
				cur.WriteByte(c)
				escaped = false
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '{':
				braceDepth++
				cur.WriteByte(c)
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
				cur.WriteByte(c)
			case ',':
				if braceDepth == 0 {
					parts = append(parts, cur.String())
					cur.Reset()
					continue
				}
				cur.WriteByte(c)
			default:
				cur.WriteByte(c)
			}
		}
		if cur.Len() > 0 {
			parts = append(parts, cur.String())
		}
	}
	found := false
	val := ""
	for _, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == "serviceAccount.name" {
			val = strings.TrimSpace(v)
			found = true
		}
	}
	return val, found
}

func readHelmValuesFileServiceAccountName(repoRoot, valuesPath string) (saName string, found bool, ok bool) {
	absPath, valid := resolveRepoFilePath(repoRoot, valuesPath)
	if !valid {
		return "", false, false
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return "", false, false
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return "", false, false
	}
	saRaw, hasSA := parsed["serviceAccount"]
	if !hasSA || saRaw == nil {
		return "", false, true
	}
	saMap, isMap := saRaw.(map[string]any)
	if !isMap {
		return "", false, false
	}
	nameRaw, hasName := saMap["name"]
	if !hasName {
		return "", false, true
	}
	if nameRaw == nil {
		return "", true, true
	}
	nameStr, isStr := nameRaw.(string)
	if !isStr {
		return "", false, false
	}
	return strings.TrimSpace(nameStr), true, true
}

// splitHelmSetJSONEntries splits a Helm `--set-json` argument on top-level
// commas outside JSON strings (`"..."`), objects (`{...}`), and arrays (`[...]`),
// returning ok=false if quotes or brackets are unbalanced.
func splitHelmSetJSONEntries(expr string) ([]string, bool) {
	var parts []string
	var cur strings.Builder
	inString := false
	escaped := false
	braceDepth := 0
	bracketDepth := 0
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inString {
			cur.WriteByte(c)
			switch c {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
			cur.WriteByte(c)
		case '{':
			braceDepth++
			cur.WriteByte(c)
		case '}':
			if braceDepth == 0 {
				return nil, false
			}
			braceDepth--
			cur.WriteByte(c)
		case '[':
			bracketDepth++
			cur.WriteByte(c)
		case ']':
			if bracketDepth == 0 {
				return nil, false
			}
			bracketDepth--
			cur.WriteByte(c)
		case ',':
			if braceDepth == 0 && bracketDepth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	if inString || escaped || braceDepth != 0 || bracketDepth != 0 {
		return nil, false
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts, true
}

func extractHelmSetJSONServiceAccountName(expr string) (saName string, found bool, unresolved bool) {
	parts, ok := splitHelmSetJSONEntries(expr)
	if !ok {
		return "", false, true
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			return "", false, true
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "serviceAccount.name":
			if v == "null" {
				saName = ""
				found = true
				unresolved = false
				continue
			}
			var nameStr string
			if err := json.Unmarshal([]byte(v), &nameStr); err != nil {
				return "", false, true
			}
			saName = strings.TrimSpace(nameStr)
			found = true
			unresolved = false
		case "serviceAccount":
			var obj map[string]any
			if err := json.Unmarshal([]byte(v), &obj); err != nil {
				return "", false, true
			}
			nameRaw, hasName := obj["name"]
			if !hasName {
				continue
			}
			if nameRaw == nil {
				saName = ""
				found = true
				unresolved = false
				continue
			}
			nameStr, isStr := nameRaw.(string)
			if !isStr {
				return "", false, true
			}
			saName = strings.TrimSpace(nameStr)
			found = true
			unresolved = false
		}
	}
	return saName, found, unresolved
}

// extractHelmInstallTarget parses the guide's `helm install` or
// `helm upgrade --install` (including `--install=true` / `-i=true`) command for
// `deploy/helm/bigquery-otel-collector` in a flag-aware manner (handling boolean
// flags such as `--wait` / `--create-namespace` and value-taking flags such as
// `-n` / `--namespace` / `--set` / `--set-string` / `--set-literal` /
// `--set-json` / `--set-file` / `-f` / `--values`). It reads repo-local `-f` /
// `--values` YAML files for `serviceAccount.name` overrides and fails closed if
// an external/uninspectable values file or unresolved override prevents
// determining the effective KSA identity.
type helmSAOverride struct {
	set          bool
	val          string
	singleQuoted bool
	unresolved   string
}

func extractHelmInstallTarget(doc, repoRoot, defaultRelease string) (releaseName, namespace, serviceAccountName string, problems []string) {
	shellVars := map[string]string{}
	singleQuotedShellVars := map[string]bool{}
	exportedVars := map[string]bool{}
	exportedHelmNS := ""
	exportedHelmNSSingleQuoted := false
	var dynamicChartProblems []string
	for _, b := range extractFencedBlocks(doc) {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		for _, cmd := range logicalShellCommands(b.body) {
			for _, stmt := range splitSimpleShellStatements(cmd) {
				metaWords := splitQuickstartShellWordsWithMeta(stmt)
				if len(metaWords) == 0 {
					continue
				}
				if metaWords[0].text == "export" {
					unexport := false
					for _, arg := range metaWords[1:] {
						if strings.HasPrefix(arg.text, "-") {
							if strings.Contains(arg.text[1:], "n") {
								unexport = true
							}
							continue
						}
						if k, v, ok := strings.Cut(arg.text, "="); ok && k != "" {
							val := v
							unexpanded := arg.singleQuotedVar
							if !unexpanded {
								val, unexpanded = resolveSimpleShellVarRef(v, shellVars, singleQuotedShellVars)
							}
							shellVars[k] = val
							singleQuotedShellVars[k] = unexpanded
							if unexport {
								delete(exportedVars, k)
								if k == "HELM_NAMESPACE" {
									exportedHelmNS = ""
									exportedHelmNSSingleQuoted = false
								}
							} else {
								exportedVars[k] = true
								if k == "HELM_NAMESPACE" {
									exportedHelmNS = val
									exportedHelmNSSingleQuoted = unexpanded
								}
							}
						} else if arg.text != "" {
							if unexport {
								delete(exportedVars, arg.text)
								if arg.text == "HELM_NAMESPACE" {
									exportedHelmNS = ""
									exportedHelmNSSingleQuoted = false
								}
							} else {
								exportedVars[arg.text] = true
								if arg.text == "HELM_NAMESPACE" {
									exportedHelmNS = shellVars[arg.text]
									exportedHelmNSSingleQuoted = singleQuotedShellVars[arg.text]
								}
							}
						}
					}
					continue
				}
				if metaWords[0].text == "unset" {
					for _, arg := range metaWords[1:] {
						if strings.HasPrefix(arg.text, "-") || arg.text == "" {
							continue
						}
						delete(shellVars, arg.text)
						delete(singleQuotedShellVars, arg.text)
						delete(exportedVars, arg.text)
						if arg.text == "HELM_NAMESPACE" {
							exportedHelmNS = ""
							exportedHelmNSSingleQuoted = false
						}
					}
					continue
				}
				inlineVars := map[string]string{}
				inlineSingleQuoted := map[string]bool{}
				idx := 0
				for idx < len(metaWords) && strings.Contains(metaWords[idx].text, "=") && !strings.HasPrefix(metaWords[idx].text, "-") {
					if k, v, ok := strings.Cut(metaWords[idx].text, "="); ok && k != "" {
						val := v
						unexpanded := metaWords[idx].singleQuotedVar
						if !unexpanded {
							val, unexpanded = resolveSimpleShellVarRef(v, shellVars, singleQuotedShellVars)
						}
						inlineVars[k] = val
						inlineSingleQuoted[k] = unexpanded
					}
					idx++
				}
				if idx >= len(metaWords) {
					for k, v := range inlineVars {
						shellVars[k] = v
						singleQuotedShellVars[k] = inlineSingleQuoted[k]
						if k == "HELM_NAMESPACE" && exportedVars[k] {
							exportedHelmNS = v
							exportedHelmNSSingleQuoted = inlineSingleQuoted[k]
						}
					}
					continue
				}
				if metaWords[idx].text != "helm" {
					continue
				}
				stmtVars := make(map[string]string, len(shellVars)+len(inlineVars))
				stmtUnexpandedVars := make(map[string]bool, len(singleQuotedShellVars)+len(inlineSingleQuoted))
				for k, v := range shellVars {
					stmtVars[k] = v
				}
				for k, v := range singleQuotedShellVars {
					stmtUnexpandedVars[k] = v
				}
				for k, v := range inlineVars {
					stmtVars[k] = v
				}
				for k, v := range inlineSingleQuoted {
					stmtUnexpandedVars[k] = v
				}
				effectiveEnvHelmNS := exportedHelmNS
				effectiveEnvHelmNSSingleQuoted := exportedHelmNSSingleQuoted
				if v, ok := inlineVars["HELM_NAMESPACE"]; ok {
					effectiveEnvHelmNS = v
					effectiveEnvHelmNSSingleQuoted = inlineSingleQuoted["HELM_NAMESPACE"]
				}
				subcmd := ""
				hasInstallFlag := false
				ns := ""
				nsSingleQuoted := false
				// Follow real Helm v3 MergeValues precedence (weakest -> strongest):
				// -f/--values < --set-json < --set < --set-string < --set-file < --set-literal.
				var (
					valuesFileTier helmSAOverride
					setJSONTier    helmSAOverride
					setTier        helmSAOverride
					setStringTier  helmSAOverride
					setFileTier    helmSAOverride
					setLiteralTier helmSAOverride
				)
				var pos []quickstartShellWord
				danglingNSFlag := ""
				endFlags := false
				for i := idx + 1; i < len(metaWords); i++ {
					mt := metaWords[i]
					tok := mt.text
					if !endFlags {
						if tok == "--" {
							endFlags = true
							continue
						}
						if val, ok := strings.CutPrefix(tok, "--namespace="); ok {
							if mt.singleQuotedVar {
								ns = val
								nsSingleQuoted = true
							} else {
								ns, nsSingleQuoted = resolveSimpleShellVarRef(val, stmtVars, stmtUnexpandedVars)
							}
							continue
						}
						if val, ok := strings.CutPrefix(tok, "-n="); ok {
							if mt.singleQuotedVar {
								ns = val
								nsSingleQuoted = true
							} else {
								ns, nsSingleQuoted = resolveSimpleShellVarRef(val, stmtVars, stmtUnexpandedVars)
							}
							continue
						}
						if tok == "-n" || tok == "--namespace" {
							if i+1 < len(metaWords) && !strings.HasPrefix(metaWords[i+1].text, "-") {
								nextMT := metaWords[i+1]
								if nextMT.singleQuotedVar {
									ns = nextMT.text
									nsSingleQuoted = true
								} else {
									ns, nsSingleQuoted = resolveSimpleShellVarRef(nextMT.text, stmtVars, stmtUnexpandedVars)
								}
								i++
							} else {
								danglingNSFlag = tok
							}
							continue
						}
						// Attached short-flag spelling `-n<namespace>` (e.g. `-nobservability`).
						if strings.HasPrefix(tok, "-n") && !strings.HasPrefix(tok, "--") && len(tok) > 2 {
							val := tok[2:]
							if mt.singleQuotedVar {
								ns = val
								nsSingleQuoted = true
							} else {
								ns, nsSingleQuoted = resolveSimpleShellVarRef(val, stmtVars, stmtUnexpandedVars)
							}
							continue
						}
						// Clustered pflag shorthand `-in <ns>`, `-in=<ns>`, or `-in<ns>`
						// (combines `--install` and `--namespace` on `helm upgrade`).
						if !strings.HasPrefix(tok, "--") && strings.HasPrefix(tok, "-in") {
							hasInstallFlag = true
							restNS := tok[3:]
							switch {
							case restNS == "":
								if i+1 < len(metaWords) && !strings.HasPrefix(metaWords[i+1].text, "-") {
									nextMT := metaWords[i+1]
									if nextMT.singleQuotedVar {
										ns = nextMT.text
										nsSingleQuoted = true
									} else {
										ns, nsSingleQuoted = resolveSimpleShellVarRef(nextMT.text, stmtVars, stmtUnexpandedVars)
									}
									i++
								} else {
									danglingNSFlag = tok
								}
							case strings.HasPrefix(restNS, "="):
								val := restNS[1:]
								if mt.singleQuotedVar {
									ns = val
									nsSingleQuoted = true
								} else {
									ns, nsSingleQuoted = resolveSimpleShellVarRef(val, stmtVars, stmtUnexpandedVars)
								}
							default:
								if mt.singleQuotedVar {
									ns = restNS
									nsSingleQuoted = true
								} else {
									ns, nsSingleQuoted = resolveSimpleShellVarRef(restNS, stmtVars, stmtUnexpandedVars)
								}
							}
							continue
						}
						valuesFile := ""
						valuesSingleQuoted := false
						isValuesFlag := false
						switch {
						case strings.HasPrefix(tok, "--values="):
							valuesFile = strings.TrimPrefix(tok, "--values=")
							valuesSingleQuoted = mt.singleQuotedVar
							isValuesFlag = true
						case strings.HasPrefix(tok, "-f="):
							valuesFile = strings.TrimPrefix(tok, "-f=")
							valuesSingleQuoted = mt.singleQuotedVar
							isValuesFlag = true
						case (tok == "-f" || tok == "--values") && i+1 < len(metaWords):
							nextMT := metaWords[i+1]
							valuesFile = nextMT.text
							valuesSingleQuoted = nextMT.singleQuotedVar
							i++
							isValuesFlag = true
						}
						if isValuesFlag {
							vfResolved := valuesFile
							if !valuesSingleQuoted {
								vfResolved, valuesSingleQuoted = resolveSimpleShellVarRef(valuesFile, stmtVars, stmtUnexpandedVars)
							}
							sa, found, ok := readHelmValuesFileServiceAccountName(repoRoot, vfResolved)
							if !ok || valuesSingleQuoted {
								valuesFileTier.unresolved = fmt.Sprintf("Helm install passes values file %q that cannot be read in repo without an explicit --set serviceAccount.name=... override; cannot statically verify KSA identity", vfResolved)
							} else if found {
								valuesFileTier = helmSAOverride{set: true, val: sa}
							}
							continue
						}
						setVal := ""
						setSingleQuoted := false
						var setTargetTier *helmSAOverride
						isLiteralSet := false
						switch {
						case strings.HasPrefix(tok, "--set="):
							setVal = strings.TrimPrefix(tok, "--set=")
							setSingleQuoted = mt.singleQuotedVar
							setTargetTier = &setTier
						case strings.HasPrefix(tok, "--set-string="):
							setVal = strings.TrimPrefix(tok, "--set-string=")
							setSingleQuoted = mt.singleQuotedVar
							setTargetTier = &setStringTier
						case strings.HasPrefix(tok, "--set-literal="):
							setVal = strings.TrimPrefix(tok, "--set-literal=")
							setSingleQuoted = mt.singleQuotedVar
							setTargetTier = &setLiteralTier
							isLiteralSet = true
						case (tok == "--set" || tok == "--set-string" || tok == "--set-literal") && i+1 < len(metaWords):
							nextMT := metaWords[i+1]
							setVal = nextMT.text
							setSingleQuoted = nextMT.singleQuotedVar
							i++
							switch tok {
							case "--set":
								setTargetTier = &setTier
							case "--set-string":
								setTargetTier = &setStringTier
							case "--set-literal":
								setTargetTier = &setLiteralTier
								isLiteralSet = true
							}
						}
						if setTargetTier != nil {
							if v, ok := extractHelmSetServiceAccountName(setVal, isLiteralSet); ok {
								if setSingleQuoted && strings.Contains(v, "$") {
									*setTargetTier = helmSAOverride{set: true, val: v, singleQuoted: true}
								} else {
									resVal, resUnexp := resolveSimpleShellVarRef(v, stmtVars, stmtUnexpandedVars)
									*setTargetTier = helmSAOverride{set: true, val: resVal, singleQuoted: resUnexp}
								}
							}
							continue
						}
						setJSONVal := ""
						setJSONSingleQuoted := false
						isSetJSON := false
						switch {
						case strings.HasPrefix(tok, "--set-json="):
							setJSONVal = strings.TrimPrefix(tok, "--set-json=")
							setJSONSingleQuoted = mt.singleQuotedVar
							isSetJSON = true
						case tok == "--set-json" && i+1 < len(metaWords):
							nextMT := metaWords[i+1]
							setJSONVal = nextMT.text
							setJSONSingleQuoted = nextMT.singleQuotedVar
							i++
							isSetJSON = true
						}
						if isSetJSON {
							sa, found, bad := extractHelmSetJSONServiceAccountName(setJSONVal)
							if bad {
								setJSONTier = helmSAOverride{unresolved: fmt.Sprintf("cannot statically determine Helm serviceAccount.name from %q", tok)}
							} else if found {
								if setJSONSingleQuoted && strings.Contains(sa, "$") {
									setJSONTier = helmSAOverride{set: true, val: sa, singleQuoted: true}
								} else {
									resVal, resUnexp := resolveSimpleShellVarRef(sa, stmtVars, stmtUnexpandedVars)
									setJSONTier = helmSAOverride{set: true, val: resVal, singleQuoted: resUnexp}
								}
							}
							continue
						}
						setFileVal := ""
						isSetFile := false
						switch {
						case strings.HasPrefix(tok, "--set-file="):
							setFileVal = strings.TrimPrefix(tok, "--set-file=")
							isSetFile = true
						case tok == "--set-file" && i+1 < len(metaWords):
							setFileVal = metaWords[i+1].text
							i++
							isSetFile = true
						}
						if isSetFile {
							if _, ok := extractHelmSetServiceAccountName(setFileVal, false); ok {
								setFileTier = helmSAOverride{unresolved: fmt.Sprintf("cannot statically determine Helm serviceAccount.name from %q", "--set-file "+setFileVal)}
							}
							continue
						}
						if tok == "--install" || tok == "-i" {
							hasInstallFlag = true
							continue
						}
						if val, ok := strings.CutPrefix(tok, "--install="); ok {
							if b, err := strconv.ParseBool(val); err == nil {
								hasInstallFlag = b
							}
							continue
						}
						if val, ok := strings.CutPrefix(tok, "-i="); ok {
							if b, err := strconv.ParseBool(val); err == nil {
								hasInstallFlag = b
							}
							continue
						}
						if helmInstallValueFlags[tok] && i+1 < len(metaWords) {
							i++
							continue
						}
						if strings.HasPrefix(tok, "-") {
							continue
						}
					}
					if subcmd == "" {
						subcmd = tok
						continue
					}
					pos = append(pos, mt)
				}
				if subcmd != "install" && (subcmd != "upgrade" || !hasInstallFlag) {
					continue
				}
				if len(pos) < 2 {
					continue
				}
				chartPath := pos[1].text
				chartUnexpanded := pos[1].singleQuotedVar
				if !chartUnexpanded {
					chartPath, chartUnexpanded = expandShellVarsInString(chartPath, stmtVars, stmtUnexpandedVars)
				}
				if !strings.HasSuffix(strings.TrimSuffix(chartPath, "/"), "deploy/helm/bigquery-otel-collector") {
					if chartUnexpanded {
						dynamicChartProblems = append(dynamicChartProblems, fmt.Sprintf("Helm install chart path wraps shell variable expansion in single quotes or escaped '\\$': %q", chartPath))
					} else if strings.ContainsAny(chartPath, "$`") {
						dynamicChartProblems = append(dynamicChartProblems, fmt.Sprintf("cannot statically determine Helm chart path from %q", chartPath))
					}
					continue
				}
				if chartUnexpanded {
					problems = append(problems, fmt.Sprintf("Helm install chart path wraps shell variable expansion in single quotes or escaped '\\$': %q", chartPath))
				} else if strings.ContainsAny(chartPath, "$`") {
					problems = append(problems, fmt.Sprintf("cannot statically determine Helm chart path from %q", chartPath))
				}
				if ns == "" && (effectiveEnvHelmNS != "" || effectiveEnvHelmNSSingleQuoted) {
					ns = effectiveEnvHelmNS
					nsSingleQuoted = effectiveEnvHelmNSSingleQuoted
				}
				rel := pos[0].text
				relUnexpanded := pos[0].singleQuotedVar
				if !relUnexpanded {
					rel, relUnexpanded = resolveSimpleShellVarRef(rel, stmtVars, stmtUnexpandedVars)
				}
				if relUnexpanded {
					problems = append(problems, fmt.Sprintf("Helm release name wraps shell variable expansion in single quotes or escaped '\\$': %q", rel))
				}
				saName := ""
				saSingleQuoted := false
				unresolvedSAMsg := ""
				for _, tier := range []helmSAOverride{valuesFileTier, setJSONTier, setTier, setStringTier, setFileTier, setLiteralTier} {
					if tier.unresolved != "" {
						unresolvedSAMsg = tier.unresolved
						saSingleQuoted = false
					} else if tier.set {
						saName = tier.val
						saSingleQuoted = tier.singleQuoted
						unresolvedSAMsg = ""
					}
				}
				if unresolvedSAMsg != "" {
					problems = append(problems, unresolvedSAMsg)
				}
				if strings.ContainsAny(rel, "$`") && !relUnexpanded {
					problems = append(problems, fmt.Sprintf("cannot statically determine Helm release name from %q", rel))
				}
				if danglingNSFlag != "" {
					problems = append(problems, fmt.Sprintf("Helm install passes dangling %q flag with no namespace value", danglingNSFlag))
				}
				if nsSingleQuoted {
					problems = append(problems, fmt.Sprintf("Helm namespace wraps shell variable expansion in single quotes or escaped '\\$': %q", ns))
				} else if strings.ContainsAny(ns, "$`") && ns != "$GKE_NAMESPACE" && ns != "${GKE_NAMESPACE}" {
					problems = append(problems, fmt.Sprintf("cannot statically determine Helm namespace from %q", ns))
				}
				if saSingleQuoted {
					problems = append(problems, fmt.Sprintf("Helm serviceAccount.name wraps shell variable expansion in single quotes or escaped '\\$': %q", saName))
				} else if strings.ContainsAny(saName, "$`") && saName != "$GKE_KSA" && saName != "${GKE_KSA}" {
					problems = append(problems, fmt.Sprintf("cannot statically determine Helm serviceAccount.name from %q", saName))
				}
				return rel, ns, saName, problems
			}
		}
	}
	return defaultRelease, "", "", dynamicChartProblems
}

// allowedGKEMembers returns the valid GKE Workload Identity `--member` strings
// for the guide's Helm install target. Keeping the `<namespace>` and
// `<release>-sa` placeholders allowed alongside concrete values is intentional
// so guides can document generic templates without forcing every snippet to
// hardcode a cluster namespace or release name; when helm install omits
// `-n`/`--namespace` (and `HELM_NAMESPACE` is unset), Helm uses the active
// kubeconfig context namespace rather than guaranteed `default`, so only
// `<namespace>` is accepted until an explicit namespace is configured.
func allowedGKEMembers(poolPrefixes []string, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix string) []string {
	nsCandidates := []string{"<namespace>"}
	if wantNamespace != "" {
		nsCandidates = append(nsCandidates, wantNamespace)
	}
	var ksaCandidates []string
	if wantServiceAccountName != "" {
		// Per deploy/helm/bigquery-otel-collector/templates/serviceaccount.yaml,
		// a non-empty serviceAccount.name overrides `<release>-sa`.
		ksaCandidates = []string{wantServiceAccountName}
	} else {
		ksaCandidates = []string{"<release>" + wantKSASuffix, wantReleaseName + wantKSASuffix}
	}
	var allowed []string
	for _, pool := range poolPrefixes {
		for _, ns := range nsCandidates {
			for _, ksa := range ksaCandidates {
				m := "serviceAccount:" + pool + ".svc.id.goog[" + ns + "/" + ksa + "]"
				if !slices.Contains(allowed, m) {
					allowed = append(allowed, m)
				}
			}
		}
	}
	return allowed
}

type quickstartShellWord struct {
	text             string
	singleQuotedVar  bool
	hadLiteralDollar bool
}

// splitQuickstartShellWordsWithMeta splits a single logical shell command into
// argv tokens while recording whether any `$VAR` / `${VAR}` reference occurred
// inside single quotes (`'...'`), where POSIX shells do not expand variables,
// and whether any literal `$` (including `$1` or trailing `$`) arrived via
// single quotes or `\$`.
func splitQuickstartShellWordsWithMeta(cmd string) []quickstartShellWord {
	var words []quickstartShellWord
	var cur strings.Builder
	inToken := false
	singleQuotedVar := false
	hadLiteralDollar := false
	inSingle := false
	inDouble := false
	escaped := false
	flush := func() {
		if inToken {
			words = append(words, quickstartShellWord{
				text:             cur.String(),
				singleQuotedVar:  singleQuotedVar,
				hadLiteralDollar: hadLiteralDollar,
			})
			cur.Reset()
			inToken = false
			singleQuotedVar = false
			hadLiteralDollar = false
		}
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			if c == '$' {
				hadLiteralDollar = true
				if i+1 < len(cmd) {
					next := cmd[i+1]
					if next == '{' || next == '_' || (next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z') {
						singleQuotedVar = true
					}
				}
			}
			cur.WriteByte(c)
			inToken = true
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				if c == '$' {
					hadLiteralDollar = true
					if i+1 < len(cmd) {
						next := cmd[i+1]
						if next == '{' || next == '_' || (next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z') {
							singleQuotedVar = true
						}
					}
				}
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(cmd) && (cmd[i+1] == '"' || cmd[i+1] == '\\' || cmd[i+1] == '$' || cmd[i+1] == '`') {
					escaped = true
				} else {
					cur.WriteByte(c)
				}
			case '"':
				inDouble = false
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			flush()
		case '#':
			if !inToken {
				return words
			}
			cur.WriteByte(c)
		case '\\':
			escaped = true
			inToken = true
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	flush()
	return words
}

// splitQuickstartShellWords splits a single logical shell command into argv
// tokens, handling single quotes, double quotes, backslash escapes, and POSIX
// unquoted word-start `#` comments without executing the command.
func splitQuickstartShellWords(cmd string) []string {
	meta := splitQuickstartShellWordsWithMeta(cmd)
	words := make([]string, len(meta))
	for i, w := range meta {
		words[i] = w.text
	}
	return words
}

func validateSingleGKEBindingInvocation(calls []recordedInvocation, wantSAID, wantBQProject, wantPoolProject, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix string) []string {
	var problems []string
	var bindingCalls []recordedInvocation
	for _, c := range calls {
		if len(c.args) >= 3 && c.args[0] == "iam" && c.args[1] == "service-accounts" && c.args[2] == "add-iam-policy-binding" {
			bindingCalls = append(bindingCalls, c)
		}
	}
	if len(bindingCalls) != 1 {
		return []string{fmt.Sprintf("GKE Workload Identity binding fence recorded %d gcloud iam service-accounts add-iam-policy-binding calls, want 1", len(bindingCalls))}
	}
	args := bindingCalls[0].args
	expandedSAID := wantSAID
	if expandedSAID == "$BQ_SA" || expandedSAID == "${BQ_SA}" {
		expandedSAID = "bq-otel-sa"
	}
	wantSAEmail := expandedSAID + "@" + wantBQProject + ".iam.gserviceaccount.com"
	positionals := extractPositionalArgs(args[3:], gcloudBindingValueFlags...)
	if len(positionals) != 1 || positionals[0] != wantSAEmail {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must target exact GCP service account %q, got positionals %q (args %q)", wantSAEmail, positionals, args))
	}
	roles := extractAllCLIFlagValues(args[3:], "--role")
	if len(roles) == 0 {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser, got args %q", args))
	} else {
		for _, role := range roles {
			if role != "roles/iam.workloadIdentityUser" {
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser, got --role=%q (args %q)", role, args))
			}
		}
	}
	members := extractAllCLIFlagValues(args[3:], "--member")
	expandedNS := wantNamespace
	if expandedNS == "$GKE_NAMESPACE" || expandedNS == "${GKE_NAMESPACE}" {
		expandedNS = "otel-ns"
	}
	expandedSAName := wantServiceAccountName
	if expandedSAName == "$GKE_KSA" || expandedSAName == "${GKE_KSA}" {
		expandedSAName = "otel-ksa"
	}
	allowedMembers := allowedGKEMembers([]string{wantPoolProject}, wantReleaseName, expandedNS, expandedSAName, wantKSASuffix)
	wantPoolPrefix := "serviceAccount:" + wantPoolProject + ".svc.id.goog["
	if len(members) == 0 {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must target a .svc.id.goog[...] member, got args %q", args))
	} else {
		for _, member := range members {
			switch {
			case !strings.Contains(member, ".svc.id.goog["):
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must target a .svc.id.goog[...] member, got --member=%q (args %q)", member, args))
			case !strings.HasPrefix(member, "serviceAccount:"):
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command --member must start with serviceAccount:, got %q", member))
			case !strings.HasPrefix(member, wantPoolPrefix):
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must use a separate cluster-project variable (GKE_PROJECT=%q) for .svc.id.goog rather than forcing BQ_PROJECT (%q), got --member=%q", wantPoolProject, wantBQProject, member))
			case !slices.Contains(allowedMembers, member):
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command --member = %q, want one of %q (matching Helm release/namespace)", member, allowedMembers))
			}
		}
	}
	return problems
}

type guideEnvAssign struct {
	name            string
	rawValue        string
	singleQuotedVar bool
	onlyIfEmpty     bool
}

type guideEnvOp struct {
	unset           bool
	name            string
	rawValue        string
	singleQuotedVar bool
	onlyIfEmpty     bool
	// batch holds simultaneous assignments from a single `export A=... B=...`
	// statement, where POSIX/Bash expands all argument values against the
	// pre-`export` environment before applying any of the assignments.
	batch []guideEnvAssign
}

type guideShellEnv struct {
	vars                   map[string]string
	unexpanded             map[string]bool
	exported               map[string]bool
	gkeProjectDefined      bool
	unconditionalGKEProjBQ bool
	singleQuotedGKEProj    string
	prematureGKEProj       map[string]bool
	ops                    []guideEnvOp
}

func (e guideShellEnv) clone() guideShellEnv {
	out := guideShellEnv{
		vars:                   make(map[string]string, len(e.vars)),
		unexpanded:             make(map[string]bool, len(e.unexpanded)),
		exported:               make(map[string]bool, len(e.exported)),
		gkeProjectDefined:      e.gkeProjectDefined,
		unconditionalGKEProjBQ: e.unconditionalGKEProjBQ,
		singleQuotedGKEProj:    e.singleQuotedGKEProj,
		prematureGKEProj:       make(map[string]bool, len(e.prematureGKEProj)),
		ops:                    slices.Clone(e.ops),
	}
	for k, v := range e.vars {
		out.vars[k] = v
	}
	for k, v := range e.unexpanded {
		out.unexpanded[k] = v
	}
	for k, v := range e.exported {
		out.exported[k] = v
	}
	for k, v := range e.prematureGKEProj {
		out.prematureGKEProj[k] = v
	}
	return out
}

// referencesPrematureGKEProject reports the name of any variable referenced in
// s that captured bare `$GKE_PROJECT`/`${GKE_PROJECT}` before `GKE_PROJECT`
// was defaulted in earlier shell statements.
func referencesPrematureGKEProject(s string, env guideShellEnv) string {
	if len(env.prematureGKEProj) == 0 || !strings.Contains(s, "$") {
		return ""
	}
	for _, tok := range balancedShellVarTokenRE.FindAllString(s, -1) {
		var name string
		if strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}") {
			name = tok[2 : len(tok)-1]
		} else {
			name = tok[1:]
		}
		if env.prematureGKEProj[name] {
			return name
		}
	}
	return ""
}

func rhsCapturesPrematureGKEProject(rawRHS string, env guideShellEnv) bool {
	if !env.gkeProjectDefined && gkeProjectPlainOrBracedRE.MatchString(rawRHS) {
		return true
	}
	return referencesPrematureGKEProject(rawRHS, env) != ""
}

// gkeProjectRawProvidesNonEmptyDefault reports whether rawV assigns a non-empty
// fallback or concrete value to GKE_PROJECT (returning false for empty `""`,
// bare self-reference `$GKE_PROJECT`, or empty-default `${GKE_PROJECT:-}` /
// `${GKE_PROJECT-}` / `${GKE_PROJECT:=}` / `${GKE_PROJECT=}`).
func gkeProjectRawProvidesNonEmptyDefault(rawV string) bool {
	v := strings.TrimSpace(rawV)
	if v == "" || v == "$GKE_PROJECT" || v == "${GKE_PROJECT}" {
		return false
	}
	if strings.HasPrefix(v, "${GKE_PROJECT") && strings.HasSuffix(v, "}") {
		rest := v[len("${GKE_PROJECT") : len(v)-1]
		for _, op := range []string{":-", "-", ":=", "="} {
			if def, ok := strings.CutPrefix(rest, op); ok {
				return strings.TrimSpace(def) != ""
			}
		}
	}
	return true
}

func isRawBQProjectRef(rawV string) bool {
	v := strings.TrimSpace(rawV)
	return v == "$BQ_PROJECT" || v == "${BQ_PROJECT}"
}

// extractColonDefaultAssigns parses POSIX no-op `: "${VAR:=default}"` /
// `: "${VAR=default}"` parameter-default assignments from s.
func extractColonDefaultAssigns(s string) []guideEnvAssign {
	var out []guideEnvAssign
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) || s[i+1] != '{' {
			continue
		}
		depth := 1
		j := i + 2
		for j < len(s) && depth > 0 {
			switch s[j] {
			case '{':
				depth++
			case '}':
				depth--
			}
			j++
		}
		if depth != 0 {
			continue
		}
		inner := s[i+2 : j-1]
		nameEnd := 0
		for nameEnd < len(inner) {
			ch := inner[nameEnd]
			if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9' && nameEnd > 0) || ch == '_' {
				nameEnd++
			} else {
				break
			}
		}
		if nameEnd > 0 {
			name := inner[:nameEnd]
			rest := inner[nameEnd:]
			if strings.HasPrefix(rest, ":=") || strings.HasPrefix(rest, "=") {
				out = append(out, guideEnvAssign{
					name:     name,
					rawValue: s[i:j],
				})
			}
		}
		i = j - 1
	}
	return out
}

// extractEmptyGuardVar recognizes POSIX/Bash empty-variable guards such as
// `[ -z "${GKE_PROJECT:-}" ]`, `[[ -z "$GKE_PROJECT" ]]`, `test -z "$GKE_PROJECT"`,
// or `[ "${GKE_PROJECT:-}" = "" ]` and returns the guarded variable name.
func extractEmptyGuardVar(cond string) (string, bool) {
	cleaned := stripShellParamExpansionDefaults(strings.TrimSpace(cond))
	if cleaned == "" {
		return "", false
	}
	words := splitQuickstartShellWords(cleaned)
	if len(words) == 0 {
		return "", false
	}
	switch words[0] {
	case "[":
		if words[len(words)-1] != "]" {
			return "", false
		}
		words = words[1 : len(words)-1]
	case "[[":
		if words[len(words)-1] != "]]" {
			return "", false
		}
		words = words[1 : len(words)-1]
	case "test":
		words = words[1:]
	default:
		return "", false
	}
	if len(words) == 2 && words[0] == "-z" {
		return extractShellVarNameFromWord(words[1])
	}
	if len(words) == 3 && (words[1] == "=" || words[1] == "==") {
		if words[2] == "" {
			return extractShellVarNameFromWord(words[0])
		}
		if words[0] == "" {
			return extractShellVarNameFromWord(words[2])
		}
	}
	return "", false
}

func applyShellEnvStatements(body string, env *guideShellEnv, stopAtGCloud bool) {
	if env.vars == nil {
		env.vars = map[string]string{}
	}
	if env.unexpanded == nil {
		env.unexpanded = map[string]bool{}
	}
	if env.exported == nil {
		env.exported = map[string]bool{}
	}
	if env.prematureGKEProj == nil {
		env.prematureGKEProj = map[string]bool{}
	}
	updateStaticAssign := func(k, rawV, val string, unexp, onlyIfEmpty, inUnknownCond bool, evalEnv guideShellEnv) {
		if !inUnknownCond {
			env.vars[k] = val
			env.unexpanded[k] = unexp
		}
		switch {
		case k == "GKE_PROJECT":
			if unexp {
				if env.singleQuotedGKEProj == "" {
					env.singleQuotedGKEProj = k + "=" + rawV
				}
			} else {
				if !inUnknownCond && gkeProjectRawProvidesNonEmptyDefault(rawV) {
					env.gkeProjectDefined = true
				}
				if !onlyIfEmpty && isRawBQProjectRef(rawV) {
					env.unconditionalGKEProjBQ = true
				}
			}
			if !inUnknownCond {
				delete(env.prematureGKEProj, k)
			}
		case !inUnknownCond && !unexp && rhsCapturesPrematureGKEProject(rawV, evalEnv):
			env.prematureGKEProj[k] = true
		case !inUnknownCond:
			delete(env.prematureGKEProj, k)
		}
	}
	type envIfFrame struct {
		emptyGuardVar string
		guaranteed    bool
	}
	var ifStack []envIfFrame
	inIfCond := false
	currentCondState := func(shortCircuitGuard string, shortCircuitUnknown bool) (emptyGuard string, inUnknownCond bool) {
		inUnknownCond = shortCircuitUnknown
		emptyGuard = shortCircuitGuard
		for i := len(ifStack) - 1; i >= 0; i-- {
			if !ifStack[i].guaranteed {
				inUnknownCond = true
			}
			if emptyGuard == "" && ifStack[i].emptyGuardVar != "" {
				emptyGuard = ifStack[i].emptyGuardVar
			}
		}
		return emptyGuard, inUnknownCond
	}
	for _, cmd := range logicalShellCommands(body) {
		if stopAtGCloud && strings.HasPrefix(cmd, "gcloud iam service-accounts add-iam-policy-binding ") {
			return
		}
		shortCircuitGuard := ""
		shortCircuitUnknown := false
		for _, item := range splitSimpleShellStatementsWithOps(cmd) {
			stmt := strings.TrimSpace(item.stmt)
			if stmt == "" {
				continue
			}
			if item.prevOp != "&&" {
				shortCircuitGuard = ""
				if item.prevOp == "||" {
					shortCircuitUnknown = true
				} else {
					shortCircuitUnknown = false
				}
			}
			firstWord, _, hasWord := consumeFirstShellWord(stmt)
			if inIfCond && hasWord && firstWord != "then" && firstWord != "else" && firstWord != "fi" {
				if len(ifStack) > 0 {
					top := &ifStack[len(ifStack)-1]
					switch item.prevOp {
					case "||":
						// Disjunctive condition (`if [ -z "${GKE_PROJECT:-}" ] || [ -n "$BQ_PROJECT" ]`)
						// can run even when GKE_PROJECT is already set, so it is neither
						// empty-only nor guaranteed.
						top.emptyGuardVar = ""
						top.guaranteed = false
					case "&&":
						if g, ok := extractEmptyGuardVar(stmt); ok {
							if top.emptyGuardVar == "" {
								top.emptyGuardVar = g
								top.guaranteed = false
							} else if top.emptyGuardVar != g {
								top.guaranteed = false
							}
						} else {
							top.guaranteed = false
						}
					}
				}
				continue
			}
			for {
				var rest string
				firstWord, rest, hasWord = consumeFirstShellWord(stmt)
				if !hasWord {
					stmt = ""
					break
				}
				switch firstWord {
				case "if":
					guardVar, ok := extractEmptyGuardVar(rest)
					ifStack = append(ifStack, envIfFrame{emptyGuardVar: guardVar, guaranteed: ok})
					inIfCond = true
					stmt = ""
				case "elif":
					guardVar, ok := extractEmptyGuardVar(rest)
					if len(ifStack) > 0 {
						ifStack[len(ifStack)-1] = envIfFrame{emptyGuardVar: guardVar, guaranteed: ok}
					}
					inIfCond = true
					stmt = ""
				case "else":
					inIfCond = false
					if len(ifStack) > 0 {
						ifStack[len(ifStack)-1] = envIfFrame{}
					}
					stmt = strings.TrimSpace(rest)
					continue
				case "fi":
					inIfCond = false
					if len(ifStack) > 0 {
						ifStack = ifStack[:len(ifStack)-1]
					}
					stmt = ""
				case "then":
					inIfCond = false
					stmt = strings.TrimSpace(rest)
					continue
				}
				break
			}
			if stmt == "" {
				continue
			}
			if guardVar, ok := extractEmptyGuardVar(stmt); ok {
				switch {
				case item.prevOp == "||":
					shortCircuitGuard = ""
					shortCircuitUnknown = true
				case item.prevOp == "&&" && shortCircuitUnknown:
					shortCircuitGuard = guardVar
				default:
					shortCircuitGuard = guardVar
					shortCircuitUnknown = false
				}
				continue
			}
			trimmedCond := stmt
			for strings.HasPrefix(trimmedCond, "!") && len(trimmedCond) > 1 && (trimmedCond[1] == ' ' || trimmedCond[1] == '\t') {
				trimmedCond = strings.TrimLeft(trimmedCond[1:], " \t")
			}
			if strings.HasPrefix(trimmedCond, "[") || strings.HasPrefix(trimmedCond, "test ") {
				shortCircuitGuard = ""
				shortCircuitUnknown = true
				continue
			}
			metaWords := splitQuickstartShellWordsWithMeta(stmt)
			if len(metaWords) == 0 {
				continue
			}
			activeGuard, inUnknownCond := currentCondState(shortCircuitGuard, shortCircuitUnknown)
			shortCircuitGuard = ""
			shortCircuitUnknown = false
			switch metaWords[0].text {
			case ":":
				// POSIX no-op parameter default expansion, e.g. `: "${GKE_PROJECT:=$BQ_PROJECT}"`.
				for _, arg := range metaWords[1:] {
					if arg.singleQuotedVar {
						if strings.Contains(arg.text, "${GKE_PROJECT") && env.singleQuotedGKEProj == "" {
							env.singleQuotedGKEProj = arg.text
						}
						continue
					}
					for _, a := range extractColonDefaultAssigns(arg.text) {
						val, unexpRef := expandStaticGKEVars(a.rawValue, *env)
						unexp := unexpRef != ""
						updateStaticAssign(a.name, a.rawValue, val, unexp, true, inUnknownCond, *env)
						if !inUnknownCond {
							env.ops = append(env.ops, guideEnvOp{
								name:            a.name,
								rawValue:        a.rawValue,
								singleQuotedVar: unexp,
							})
						}
					}
				}
			case "export":
				// In POSIX/Bash, a single `export A=... B="$A..."` evaluates ALL argument
				// expansions against the pre-`export` environment before `export` runs.
				preEnv := env.clone()
				unexport := false
				type pendingExport struct {
					name        string
					rawValue    string
					val         string
					unexp       bool
					onlyIfEmpty bool
					unexport    bool
				}
				var pending []pendingExport
				var bareExportNames []struct {
					name     string
					unexport bool
				}
				for _, arg := range metaWords[1:] {
					if strings.HasPrefix(arg.text, "-") {
						if strings.Contains(arg.text[1:], "n") {
							unexport = true
						}
						continue
					}
					if k, v, ok := strings.Cut(arg.text, "="); ok && k != "" {
						val := v
						unexp := arg.singleQuotedVar
						if !unexp {
							var unexpRef string
							val, unexpRef = expandStaticGKEVars(v, preEnv)
							if unexpRef != "" {
								unexp = true
							}
						}
						pending = append(pending, pendingExport{
							name:        k,
							rawValue:    v,
							val:         val,
							unexp:       unexp,
							onlyIfEmpty: activeGuard != "" && activeGuard == k,
							unexport:    unexport,
						})
					} else if arg.text != "" {
						bareExportNames = append(bareExportNames, struct {
							name     string
							unexport bool
						}{name: arg.text, unexport: unexport})
					}
				}
				if len(pending) > 0 {
					batch := make([]guideEnvAssign, 0, len(pending))
					for _, p := range pending {
						updateStaticAssign(p.name, p.rawValue, p.val, p.unexp, p.onlyIfEmpty, inUnknownCond, preEnv)
						if !inUnknownCond {
							if p.unexport {
								delete(env.exported, p.name)
							} else {
								env.exported[p.name] = true
							}
							batch = append(batch, guideEnvAssign{
								name:            p.name,
								rawValue:        p.rawValue,
								singleQuotedVar: p.unexp,
								onlyIfEmpty:     p.onlyIfEmpty,
							})
						}
					}
					if len(batch) == 1 {
						env.ops = append(env.ops, guideEnvOp{
							name:            batch[0].name,
							rawValue:        batch[0].rawValue,
							singleQuotedVar: batch[0].singleQuotedVar,
							onlyIfEmpty:     batch[0].onlyIfEmpty,
						})
					} else if len(batch) > 1 {
						env.ops = append(env.ops, guideEnvOp{batch: batch})
					}
				}
				if !inUnknownCond {
					for _, b := range bareExportNames {
						if b.unexport {
							delete(env.exported, b.name)
						} else {
							env.exported[b.name] = true
						}
					}
				}
			case "unset":
				for _, arg := range metaWords[1:] {
					if strings.HasPrefix(arg.text, "-") || arg.text == "" {
						continue
					}
					if arg.text == "GKE_PROJECT" {
						env.gkeProjectDefined = false
					}
					if !inUnknownCond {
						delete(env.vars, arg.text)
						delete(env.unexpanded, arg.text)
						delete(env.exported, arg.text)
						delete(env.prematureGKEProj, arg.text)
						env.ops = append(env.ops, guideEnvOp{unset: true, name: arg.text})
					}
				}
			default:
				// Bare shell assignment list (`A=... B="$A..."` with no command)
				// evaluates strictly left-to-right in both POSIX `sh` and `bash`.
				allAssigns := true
				for _, mw := range metaWords {
					if !strings.Contains(mw.text, "=") || strings.HasPrefix(mw.text, "-") {
						allAssigns = false
						break
					}
				}
				if allAssigns {
					for _, mw := range metaWords {
						if k, v, ok := strings.Cut(mw.text, "="); ok && k != "" {
							val := v
							unexp := mw.singleQuotedVar
							if !unexp {
								var unexpRef string
								val, unexpRef = expandStaticGKEVars(v, *env)
								if unexpRef != "" {
									unexp = true
								}
							}
							onlyIfEmpty := activeGuard != "" && activeGuard == k
							updateStaticAssign(k, v, val, unexp, onlyIfEmpty, inUnknownCond, *env)
							if !inUnknownCond {
								env.ops = append(env.ops, guideEnvOp{
									name:            k,
									rawValue:        v,
									singleQuotedVar: unexp,
									onlyIfEmpty:     onlyIfEmpty,
								})
							}
						}
					}
				}
			}
		}
	}
}

// expandLiveShellVars expands POSIX `$VAR`, `${VAR}`, `${VAR:-default}`,
// `${VAR-default}`, `${VAR:+alt}`, and `${VAR+alt}` expressions against the
// variable map live at the point of assignment; unset variables expand to ""
// (matching a fresh shell, rather than backfilling later defaults).
func expandLiveShellVars(raw string, live map[string]string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] != '$' || i+1 >= len(raw) {
			b.WriteByte(raw[i])
			continue
		}
		if raw[i+1] == '{' {
			depth := 1
			j := i + 2
			for j < len(raw) && depth > 0 {
				switch raw[j] {
				case '{':
					depth++
				case '}':
					depth--
				}
				j++
			}
			if depth == 0 {
				inner := raw[i+2 : j-1]
				nameEnd := 0
				for nameEnd < len(inner) {
					ch := inner[nameEnd]
					if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9' && nameEnd > 0) || ch == '_' {
						nameEnd++
					} else {
						break
					}
				}
				if nameEnd > 0 {
					name := inner[:nameEnd]
					rest := inner[nameEnd:]
					curVal, isSet := live[name]
					switch {
					case rest == "":
						b.WriteString(curVal)
					case strings.HasPrefix(rest, ":-"):
						if curVal != "" {
							b.WriteString(curVal)
						} else {
							b.WriteString(expandLiveShellVars(rest[2:], live))
						}
					case strings.HasPrefix(rest, "-"):
						if isSet {
							b.WriteString(curVal)
						} else {
							b.WriteString(expandLiveShellVars(rest[1:], live))
						}
					case strings.HasPrefix(rest, ":="):
						if curVal != "" {
							b.WriteString(curVal)
						} else {
							def := expandLiveShellVars(rest[2:], live)
							live[name] = def
							b.WriteString(def)
						}
					case strings.HasPrefix(rest, "="):
						if isSet {
							b.WriteString(curVal)
						} else {
							def := expandLiveShellVars(rest[1:], live)
							live[name] = def
							b.WriteString(def)
						}
					case strings.HasPrefix(rest, ":+"):
						if curVal != "" {
							b.WriteString(expandLiveShellVars(rest[2:], live))
						}
					case strings.HasPrefix(rest, "+"):
						if isSet {
							b.WriteString(expandLiveShellVars(rest[1:], live))
						}
					default:
						b.WriteString(raw[i:j])
					}
					i = j - 1
					continue
				}
			}
		}
		ch := raw[i+1]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_' {
			j := i + 2
			for j < len(raw) {
				c := raw[j]
				if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
					j++
				} else {
					break
				}
			}
			name := raw[i+1 : j]
			b.WriteString(live[name])
			i = j - 1
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

// collectGuideShellEnvBeforeGKEBinding collects shell variable assignments from
// bash/sh blocks preceding the GKE Workload Identity binding block (honoring
// export, export -n, unset, heredocs, and single-quoted/escaped $VAR literals).
func collectGuideShellEnvBeforeGKEBinding(doc string) guideShellEnv {
	env := guideShellEnv{
		vars:       map[string]string{},
		unexpanded: map[string]bool{},
		exported:   map[string]bool{},
	}
	for _, b := range extractFencedBlocks(doc) {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		if strings.Contains(b.body, "gcloud iam service-accounts add-iam-policy-binding") {
			break
		}
		applyShellEnvStatements(b.body, &env, false)
	}
	return env
}

// expandShellVarsInString expands balanced `$VAR` / `${VAR}` references (any
// POSIX identifier case) embedded anywhere inside s against vars, returning
// whether any resolved variable originated from an unexpanded literal.
func expandShellVarsInString(s string, vars map[string]string, unexpandedVars map[string]bool) (string, bool) {
	if len(vars) == 0 || !strings.Contains(s, "$") {
		return s, false
	}
	anyUnexpanded := false
	out := balancedShellVarTokenRE.ReplaceAllStringFunc(s, func(tok string) string {
		var name string
		if strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}") {
			name = tok[2 : len(tok)-1]
		} else {
			name = tok[1:]
		}
		if val, ok := vars[name]; ok && val != "" {
			if unexpandedVars[name] {
				anyUnexpanded = true
			}
			return val
		}
		return tok
	})
	return out, anyUnexpanded
}

// expandStaticGKEVars expands non-project balanced `$VAR` / `${VAR}` references
// (any POSIX identifier case, such as `$GKE_NAMESPACE`, `$ns`, `$GKE_KSA`, or
// `$BQ_SA` defined earlier in the guide) inside a static GKE binding argument
// while leaving `$BQ_PROJECT` and `$GKE_PROJECT` symbolic for cross-project checks.
func expandStaticGKEVars(s string, env guideShellEnv) (expanded string, unexpandedRef string) {
	if len(env.vars) == 0 || !strings.Contains(s, "$") {
		return s, ""
	}
	out := balancedShellVarTokenRE.ReplaceAllStringFunc(s, func(tok string) string {
		var name string
		if strings.HasPrefix(tok, "${") && strings.HasSuffix(tok, "}") {
			name = tok[2 : len(tok)-1]
		} else {
			name = tok[1:]
		}
		if name == "BQ_PROJECT" || name == "GKE_PROJECT" {
			return tok
		}
		if val, ok := env.vars[name]; ok && val != "" {
			if env.unexpanded[name] {
				unexpandedRef = val
			}
			return val
		}
		return tok
	})
	return out, unexpandedRef
}

// validateGKEBindingStaticCmd parses the logical gcloud command into argv
// tokens and checks exact single positional service account email, all --role
// flags, and all --member flags (including the `serviceAccount:` prefix) without
// relying on substring matching or external shells.
func validateGKEBindingStaticCmd(bindingCmd, wantSAID, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix string) []string {
	return validateGKEBindingStaticCmdWithEnv(bindingCmd, wantSAID, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix, guideShellEnv{})
}

func validateGKEBindingStaticCmdWithEnv(bindingCmd, wantSAID, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix string, env guideShellEnv) []string {
	var problems []string
	metaTokens := splitQuickstartShellWordsWithMeta(bindingCmd)
	tokens := make([]string, len(metaTokens))
	for i, mt := range metaTokens {
		tokens[i] = mt.text
	}
	if len(tokens) < 4 || tokens[0] != "gcloud" || tokens[1] != "iam" || tokens[2] != "service-accounts" || tokens[3] != "add-iam-policy-binding" {
		return []string{fmt.Sprintf("GKE Workload Identity binding command must invoke gcloud iam service-accounts add-iam-policy-binding, got %q", bindingCmd)}
	}
	for _, mt := range metaTokens[4:] {
		if mt.singleQuotedVar {
			problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command wraps shell variable expansion in single quotes (variables do not expand inside '...'): %q", mt.text))
		}
	}
	args := tokens[4:]
	saCandidates := []string{wantSAID}
	if wantSAID == "$BQ_SA" || wantSAID == "${BQ_SA}" {
		saCandidates = []string{"$BQ_SA", "${BQ_SA}"}
	}
	var allowedSAs []string
	for _, sa := range saCandidates {
		allowedSAs = append(allowedSAs,
			sa+"@$BQ_PROJECT.iam.gserviceaccount.com",
			sa+"@${BQ_PROJECT}.iam.gserviceaccount.com",
		)
	}
	positionals := extractPositionalArgs(args, gcloudBindingValueFlags...)
	resolvedPos := make([]string, len(positionals))
	for i, p := range positionals {
		if premVar := referencesPrematureGKEProject(p, env); premVar != "" {
			problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command references variable %q that captured $GKE_PROJECT before GKE_PROJECT was defaulted (must use a separate cluster-project variable initialized before capture)", premVar))
		}
		exp, unexp := expandStaticGKEVars(p, env)
		if unexp != "" {
			problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command references unexpanded shell variable literal: %q", unexp))
		}
		resolvedPos[i] = exp
	}
	if len(resolvedPos) != 1 || !slices.Contains(allowedSAs, resolvedPos[0]) {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must target exact GCP service account %q (allowed %q), got positionals %q", allowedSAs[0], allowedSAs, resolvedPos))
	}
	roles := extractAllCLIFlagValues(args, "--role")
	if len(roles) == 0 {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser, got args %q", args))
	} else {
		for _, role := range roles {
			if role != "roles/iam.workloadIdentityUser" {
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser, got --role=%q (args %q)", role, args))
			}
		}
	}
	members := extractAllCLIFlagValues(args, "--member")
	allowedMembers := allowedGKEMembers([]string{"$GKE_PROJECT", "${GKE_PROJECT}"}, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix)
	if len(members) == 0 {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must target a .svc.id.goog[...] member, got args %q", args))
	} else {
		for _, member := range members {
			if premVar := referencesPrematureGKEProject(member, env); premVar != "" {
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command --member references variable %q that captured $GKE_PROJECT before GKE_PROJECT was defaulted (must use a separate cluster-project variable initialized before capture)", premVar))
			}
			expandedMember, unexp := expandStaticGKEVars(member, env)
			if unexp != "" {
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command references unexpanded shell variable literal: %q", unexp))
			}
			switch {
			case !strings.Contains(expandedMember, ".svc.id.goog["):
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must target a .svc.id.goog[...] member, got --member=%q (args %q)", expandedMember, args))
			case !strings.HasPrefix(expandedMember, "serviceAccount:"):
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command --member must start with serviceAccount:, got %q", expandedMember))
			case strings.Contains(expandedMember, "$BQ_PROJECT.svc.id.goog") || strings.Contains(expandedMember, "${BQ_PROJECT}.svc.id.goog") || !gkeProjectPoolRE.MatchString(expandedMember):
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command must use a separate cluster-project variable (GKE_PROJECT) for .svc.id.goog rather than hardcoding BQ_PROJECT, got --member=%q", expandedMember))
			case !slices.Contains(allowedMembers, expandedMember):
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding command --member = %q, want one of %q", expandedMember, allowedMembers))
			}
		}
	}
	return problems
}

func validateGKEBindingFence(tb testing.TB, b fencedBlock, wantSAID, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix string) []string {
	tb.Helper()
	return validateGKEBindingFenceWithEnv(tb, b, wantSAID, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix, guideShellEnv{})
}

func isReservedRunnerEnvKey(k string) bool {
	switch k {
	case "PATH", "HOME", "GKE_REC_DIR", "SMOKE_REC_DIR", "BQ_PROJECT", "GKE_PROJECT",
		"KUBECONFIG", "CLOUDSDK_CONFIG", "GOOGLE_APPLICATION_CREDENTIALS":
		return true
	default:
		return false
	}
}

func validateGKEBindingFenceWithEnv(tb testing.TB, b fencedBlock, wantSAID, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix string, guideEnv guideShellEnv) []string {
	tb.Helper()
	var problems []string
	fenceEnv := guideShellEnv{}
	applyShellEnvStatements(b.body, &fenceEnv, true)
	if !fenceEnv.gkeProjectDefined {
		problems = append(problems, `GKE Workload Identity binding block must define GKE_PROJECT (e.g. export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}")`)
	}
	if fenceEnv.unconditionalGKEProjBQ {
		problems = append(problems, `GKE Workload Identity binding block must not force GKE_PROJECT="$BQ_PROJECT"; default it with "${GKE_PROJECT:-$BQ_PROJECT}" so cross-project clusters work`)
	}
	if fenceEnv.singleQuotedGKEProj != "" {
		problems = append(problems, fmt.Sprintf("GKE Workload Identity binding block wraps GKE_PROJECT variable expansion in single quotes (variables do not expand inside '...'): %q", fenceEnv.singleQuotedGKEProj))
	}
	blockEnv := guideEnv.clone()
	if len(blockEnv.ops) == 0 && len(blockEnv.vars) > 1 {
		// Deterministically resolve chained non-project vars in map-only test envs.
		keys := make([]string, 0, len(blockEnv.vars))
		for k := range blockEnv.vars {
			if !blockEnv.unexpanded[k] {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for pass := 0; pass < len(keys); pass++ {
			changed := false
			for _, k := range keys {
				next, unexpRef := expandStaticGKEVars(blockEnv.vars[k], blockEnv)
				if unexpRef != "" {
					blockEnv.unexpanded[k] = true
				}
				if next != blockEnv.vars[k] {
					blockEnv.vars[k] = next
					changed = true
				}
			}
			if !changed {
				break
			}
		}
	}
	applyShellEnvStatements(b.body, &blockEnv, true)
	// Static line-aware check (runs on all OSes including Windows): each
	// logical command joins only explicit trailing-backslash continuations.
	var bindingCmd string
	for _, cmd := range logicalShellCommands(b.body) {
		if strings.HasPrefix(cmd, "gcloud iam service-accounts add-iam-policy-binding ") {
			bindingCmd = cmd
			break
		}
	}
	if bindingCmd == "" {
		problems = append(problems, "GKE Workload Identity binding block missing logical gcloud iam service-accounts add-iam-policy-binding command")
	} else {
		problems = append(problems, validateGKEBindingStaticCmdWithEnv(bindingCmd, wantSAID, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix, blockEnv)...)
	}
	// Hermetic execution against a recording gcloud stub verifies the full
	// runtime argv of a single call across distinct-project and default-project
	// modes (catches broken line wraps and GKE_PROJECT="$BQ_PROJECT" overrides).
	shellBin := "bash"
	if b.lang == "sh" {
		shellBin = "sh"
	}
	if runtime.GOOS != "windows" {
		if _, err := exec.LookPath(shellBin); err == nil {
			const (
				sentinelBQProj  = "bq-dataset-proj-228"
				sentinelGKEProj = "gke-cluster-proj-228"
			)
			buildLiveEnv := func(includeGKEProj bool) []string {
				merged := map[string]string{
					"GKE_NAMESPACE": "otel-ns",
					"GKE_KSA":       "otel-ksa",
					"BQ_SA":         "bq-otel-sa",
					"BQ_PROJECT":    sentinelBQProj,
				}
				if includeGKEProj {
					// Distinct-project mode simulates a user who pre-exported GKE_PROJECT
					// before running the guide; fallback mode leaves GKE_PROJECT unset so
					// premature `$GKE_PROJECT` captures before the default expand to "".
					merged["GKE_PROJECT"] = sentinelGKEProj
				}
				applyLiveAssign := func(a guideEnvAssign, readEnv, writeEnv map[string]string) {
					if a.singleQuotedVar {
						if a.name == "GKE_PROJECT" || !isReservedRunnerEnvKey(a.name) {
							delete(writeEnv, a.name)
						}
						return
					}
					if a.name != "GKE_PROJECT" && isReservedRunnerEnvKey(a.name) {
						return
					}
					if a.onlyIfEmpty && readEnv[a.name] != "" {
						return
					}
					writeEnv[a.name] = expandLiveShellVars(a.rawValue, readEnv)
				}
				// Replay guide shell assignments from earlier blocks in exact
				// source order using only the variable state available at each
				// assignment's point, honoring simultaneous `export A=... B=...`
				// argument expansion and conditional `-z` defaults while reserving
				// runner-owned keys (`PATH`, `HOME`, `GKE_REC_DIR`, `BQ_PROJECT`, etc.).
				if len(guideEnv.ops) > 0 {
					for _, op := range guideEnv.ops {
						if op.unset {
							if op.name == "GKE_PROJECT" || !isReservedRunnerEnvKey(op.name) {
								delete(merged, op.name)
							}
							continue
						}
						if len(op.batch) > 0 {
							preMerged := make(map[string]string, len(merged))
							for k, v := range merged {
								preMerged[k] = v
							}
							for _, a := range op.batch {
								applyLiveAssign(a, preMerged, merged)
							}
							continue
						}
						applyLiveAssign(guideEnvAssign{
							name:            op.name,
							rawValue:        op.rawValue,
							singleQuotedVar: op.singleQuotedVar,
							onlyIfEmpty:     op.onlyIfEmpty,
						}, merged, merged)
					}
				} else if len(guideEnv.vars) > 0 {
					// Deterministic sorted-key bounded fixpoint replay for unit tests
					// constructing map-only guideShellEnv{vars: ...} without ops.
					keys := make([]string, 0, len(guideEnv.vars))
					for k := range guideEnv.vars {
						if isReservedRunnerEnvKey(k) || guideEnv.unexpanded[k] {
							continue
						}
						keys = append(keys, k)
					}
					slices.Sort(keys)
					for pass := 0; pass < len(keys); pass++ {
						changed := false
						for _, k := range keys {
							next := expandLiveShellVars(guideEnv.vars[k], merged)
							if prev, existed := merged[k]; !existed || prev != next {
								merged[k] = next
								changed = true
							}
						}
						if !changed {
							break
						}
					}
				}
				merged["BQ_PROJECT"] = sentinelBQProj
				out := make([]string, 0, len(merged))
				for k, v := range merged {
					out = append(out, k+"="+v)
				}
				return out
			}
			distinctCalls, err := runGKEBindingFence(tb, b.lang, b.body, buildLiveEnv(true))
			if err != nil {
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding fence execution (distinct GKE_PROJECT): %v", err))
			} else {
				problems = append(problems, validateSingleGKEBindingInvocation(distinctCalls, wantSAID, sentinelBQProj, sentinelGKEProj, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix)...)
			}
			fallbackCalls, err := runGKEBindingFence(tb, b.lang, b.body, buildLiveEnv(false))
			if err != nil {
				problems = append(problems, fmt.Sprintf("GKE Workload Identity binding fence execution (default GKE_PROJECT fallback): %v", err))
			} else {
				problems = append(problems, validateSingleGKEBindingInvocation(fallbackCalls, wantSAID, sentinelBQProj, sentinelBQProj, wantReleaseName, wantNamespace, wantServiceAccountName, wantKSASuffix)...)
			}
		}
	}
	return problems
}

func deployReadmeTerraformCDProblems(readme string) []string {
	var problems []string
	norm := docsNormalizeEOL(readme)
	for i, b := range extractFencedBlocks(norm) {
		if b.lang != "bash" && b.lang != "sh" {
			continue
		}
		if cdDeployTerraform.MatchString(b.body) {
			problems = append(problems, fmt.Sprintf("deploy/README.md bash block #%d uses `cd deploy/terraform`; use `terraform -chdir=deploy/terraform`", i+1))
		}
		if bareTFCommandRE.MatchString(b.body) {
			problems = append(problems, fmt.Sprintf("deploy/README.md bash block #%d runs bare `terraform init`/`apply`/`state` without `-chdir=deploy/terraform`", i+1))
		}
	}
	// Also check inline-code commands outside fenced blocks (such as `terraform init`,
	// `terraform state list`/`rm`, `terraform apply -...`, and imperative `run `terraform apply``).
	prose := stripFencedBlocks(norm)
	for _, m := range inlineCodeSpanRE.FindAllStringSubmatch(prose, -1) {
		code := m[1]
		if cdDeployTerraform.MatchString(code) {
			problems = append(problems, fmt.Sprintf("deploy/README.md inline code %q uses `cd deploy/terraform`; use `terraform -chdir=deploy/terraform`", code))
		}
		if bareInlineTFCommandRE.MatchString(code) {
			problems = append(problems, fmt.Sprintf("deploy/README.md inline code %q runs bare `terraform` without `-chdir=deploy/terraform`", code))
		}
	}
	for _, m := range imperativeBareInlineTFRE.FindAllString(prose, -1) {
		problems = append(problems, fmt.Sprintf("deploy/README.md imperative inline command %q runs bare `terraform` without `-chdir=deploy/terraform`", m))
	}
	return problems
}

func TestBlockquotedYAMLPreservesIndentation(t *testing.T) {
	md := "> [!NOTE]\n> ```yaml\n> exporters:\n>   bigquery:\n>     auto_create:\n>       dataset: false\n> ```\n"
	blocks := extractFencedBlocks(md)
	if len(blocks) != 1 || blocks[0].lang != "yaml" {
		t.Fatalf("extractFencedBlocks() = %+v, want 1 yaml block", blocks)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(blocks[0].body), &parsed); err != nil {
		t.Fatalf("yaml.Unmarshal on blockquoted YAML failed: %v\nbody:\n%s", err, blocks[0].body)
	}
	exporters, ok := parsed["exporters"].(map[string]any)
	if !ok {
		t.Fatalf("missing exporters map in parsed blockquoted YAML: %#v", parsed)
	}
	bq, ok := exporters["bigquery"].(map[string]any)
	if !ok {
		t.Fatalf("missing bigquery map in parsed blockquoted YAML: %#v", parsed)
	}
	ac, ok := bq["auto_create"].(map[string]any)
	if !ok || ac["dataset"] != false {
		t.Fatalf("unexpected auto_create in parsed blockquoted YAML: %#v", bq)
	}
}

func TestExpectedHelmImageTagFallback(t *testing.T) {
	t.Run("prefers_values_image_tag", func(t *testing.T) {
		got, err := expectedHelmImageTag(
			map[string]any{"image": map[string]any{"tag": "0.2.0"}},
			map[string]any{"appVersion": "0.1.0"},
		)
		if err != nil || got != "0.2.0" {
			t.Fatalf("expectedHelmImageTag() = (%q, %v), want (%q, nil)", got, err, "0.2.0")
		}
	})
	t.Run("falls_back_to_chart_appVersion_when_tag_empty", func(t *testing.T) {
		got, err := expectedHelmImageTag(
			map[string]any{"image": map[string]any{"tag": ""}},
			map[string]any{"appVersion": "0.2.0"},
		)
		if err != nil || got != "0.2.0" {
			t.Fatalf("expectedHelmImageTag() = (%q, %v), want (%q, nil)", got, err, "0.2.0")
		}
	})
	t.Run("errors_when_both_empty", func(t *testing.T) {
		if got, err := expectedHelmImageTag(
			map[string]any{"image": map[string]any{"tag": ""}},
			map[string]any{"appVersion": ""},
		); err == nil {
			t.Fatalf("expectedHelmImageTag() = (%q, nil), want error", got)
		}
	})
}

func TestDeployReadmeUsesTerraformChdir(t *testing.T) {
	readme := docsNormalizeEOL(testsupport.ReadRepoText(t, deployReadMeRelPath))
	checkMutations := func(t *testing.T, base string) {
		t.Helper()
		for _, p := range deployReadmeTerraformCDProblems(base) {
			t.Error(p)
		}
		cases := []struct {
			name   string
			mutate func(string) string
		}{
			{
				name: "cd_deploy_terraform",
				mutate: func(s string) string {
					return strings.Replace(s, "terraform -chdir=deploy/terraform init", "cd deploy/terraform\nterraform init", 1)
				},
			},
			{
				name: "bare_fenced_apply",
				mutate: func(s string) string {
					return strings.Replace(s, "terraform -chdir=deploy/terraform apply \\\n  -var=\"project_id=my-project\" \\\n  -var=\"max_staleness=15m\"", "terraform apply \\\n  -var=\"project_id=my-project\" \\\n  -var=\"max_staleness=15m\"", 1)
				},
			},
			{
				name: "bare_fenced_state_rm",
				mutate: func(s string) string {
					return strings.Replace(s, "\nterraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'", "\nterraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'", 1)
				},
			},
			{
				name: "bare_inline_state_rm",
				mutate: func(s string) string {
					return strings.Replace(s, "`terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'`", "`terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'`", 1)
				},
			},
			{
				name: "bare_inline_init",
				mutate: func(s string) string {
					return s + "\nRun `terraform init` first.\n"
				},
			},
			{
				name: "bare_inline_imperative_apply",
				mutate: func(s string) string {
					return deployInlineRunTFApplyRE.ReplaceAllStringFunc(s, func(match string) string {
						m := deployInlineRunTFApplyRE.FindStringSubmatch(match)
						prefix := "run "
						trailingArgs := ""
						if m != nil {
							if m[1] != "" {
								prefix = m[1]
							}
							trailingArgs = m[2]
						}
						return prefix + "`terraform apply" + trailingArgs + "`"
					})
				},
			},
			{
				name: "bare_inline_state_list",
				mutate: func(s string) string {
					return s + "\nInspect state with `terraform state list`.\n"
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mutated := tc.mutate(base)
				if mutated == base {
					t.Fatalf("%s mutation did not change deploy/README.md", tc.name)
				}
				if probs := deployReadmeTerraformCDProblems(mutated); len(probs) == 0 {
					t.Fatalf("expected deployReadmeTerraformCDProblems to reject %s", tc.name)
				}
			})
		}
	}
	t.Run("real_readme", func(t *testing.T) {
		checkMutations(t, readme)
	})
	if !deployCMEKStateRmRE.MatchString(readme) {
		t.Fatal("deploy/README.md missing inline CMEK state rm command")
	}
	if !deployInlineRunTFApplyRE.MatchString(readme) {
		t.Fatal("deploy/README.md missing inline imperative terraform apply command")
	}
	t.Run("without_run_word_before_inline_cmek_state_rm", func(t *testing.T) {
		withoutRun := deployCMEKStateRmRE.ReplaceAllLiteralString(
			readme,
			"(`terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'`",
		)
		checkMutations(t, withoutRun)
	})
	t.Run("with_run_word_before_inline_cmek_state_rm", func(t *testing.T) {
		withRun := deployCMEKStateRmRE.ReplaceAllLiteralString(
			readme,
			"(run `terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'`",
		)
		checkMutations(t, withRun)
	})
	rewriteFirstInlineTFApply := func(src, replacement string) string {
		loc := deployInlineRunTFApplyRE.FindStringIndex(src)
		if loc == nil {
			t.Fatal("deploy/README.md missing inline terraform -chdir=deploy/terraform apply command")
		}
		return src[:loc[0]] + replacement + src[loc[1]:]
	}
	t.Run("with_unwrapped_retry_sentence", func(t *testing.T) {
		unwrapped := rewriteFirstInlineTFApply(readme, "run `terraform -chdir=deploy/terraform apply`")
		checkMutations(t, unwrapped)
	})
	t.Run("with_line_wrap_after_run_in_retry_sentence", func(t *testing.T) {
		wrapped := rewriteFirstInlineTFApply(readme, "run\n  `terraform -chdir=deploy/terraform apply`")
		checkMutations(t, wrapped)
	})
	t.Run("with_line_wrap_before_run_and_after_command_in_retry_sentence", func(t *testing.T) {
		rewrapped := rewriteFirstInlineTFApply(readme, "\n  run `terraform -chdir=deploy/terraform apply`\n ")
		checkMutations(t, rewrapped)
	})
	t.Run("with_rerun_retry_wording", func(t *testing.T) {
		for _, verb := range []string{"rerun", "re-run", "retry"} {
			want := verb + " `terraform -chdir=deploy/terraform apply`"
			reworded := rewriteFirstInlineTFApply(readme, want)
			if !strings.Contains(reworded, want) {
				t.Fatalf("failed to construct retry wording %q", want)
			}
			checkMutations(t, reworded)
		}
	})
	t.Run("with_verb_free_retry_sentence", func(t *testing.T) {
		want := "`terraform -chdir=deploy/terraform apply`"
		verbFree := rewriteFirstInlineTFApply(readme, want)
		if !strings.Contains(verbFree, want) {
			t.Fatal("failed to construct verb-free retry sentence")
		}
		checkMutations(t, verbFree)
	})
	t.Run("with_retry_var_flags", func(t *testing.T) {
		want := "rerun `terraform -chdir=deploy/terraform apply -var=\"project_id=my-project\"`"
		withVars := rewriteFirstInlineTFApply(readme, want)
		if !strings.Contains(withVars, want) {
			t.Fatal("failed to construct retry sentence with -var flags")
		}
		checkMutations(t, withVars)
	})
}

type recordedInvocation struct {
	args []string
	body string
}

func runQuickstartSmokeScriptRaw(t *testing.T, lang, script string, extraEnv []string) (curls []recordedInvocation, bqs []recordedInvocation, out string, err error) {
	t.Helper()
	recDir := t.TempDir()
	homeDir := t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Define curl, bq, gcloud, and sleep as inline shell functions
	// (no executables written under t.TempDir, so noexec-mounted temp dirs work)
	// and execute with the shell declared on the fence (`bash` vs POSIX `sh`).
	var wrappedScript string
	var cmd *exec.Cmd
	if lang == "sh" {
		wrappedScript = `
set -eu
curl() {
  _smoke_n=1
  while [ -e "$SMOKE_REC_DIR/curl_${_smoke_n}.args" ]; do _smoke_n=$((_smoke_n + 1)); done
  printf '%s\0' "$@" > "$SMOKE_REC_DIR/curl_${_smoke_n}.args"
  cat > "$SMOKE_REC_DIR/curl_${_smoke_n}.body"
}
bq() {
  _smoke_n=1
  while [ -e "$SMOKE_REC_DIR/bq_${_smoke_n}.args" ]; do _smoke_n=$((_smoke_n + 1)); done
  printf '%s\0' "$@" > "$SMOKE_REC_DIR/bq_${_smoke_n}.args"
}
gcloud() {
  if [ "${1:-}" = "auth" ] && [ "${2:-}" = "print-identity-token" ]; then
    printf '%s\n' "test-oidc-token"
    return 0
  fi
  return 1
}
sleep() {
  return 0
}
` + script
		cmd = newBoundedCommand(ctx, "sh", "-c", wrappedScript)
	} else {
		wrappedScript = `
set -euo pipefail
curl() {
  local n=1
  while [ -e "$SMOKE_REC_DIR/curl_${n}.args" ]; do n=$((n + 1)); done
  printf '%s\0' "$@" > "$SMOKE_REC_DIR/curl_${n}.args"
  cat > "$SMOKE_REC_DIR/curl_${n}.body"
}
bq() {
  local n=1
  while [ -e "$SMOKE_REC_DIR/bq_${n}.args" ]; do n=$((n + 1)); done
  printf '%s\0' "$@" > "$SMOKE_REC_DIR/bq_${n}.args"
}
gcloud() {
  if [ "${1:-}" = "auth" ] && [ "${2:-}" = "print-identity-token" ]; then
    printf '%s\n' "test-oidc-token"
    return 0
  fi
  return 1
}
sleep() {
  return 0
}
` + script
		cmd = newBoundedBashCommand(ctx, "--noprofile", "--norc", "-c", wrappedScript)
	}

	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"SMOKE_REC_DIR=" + recDir,
		"BQ_PROJECT=my-project",
		"BQ_DATASET=otel",
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	rawOut, runErr := cmd.CombinedOutput()
	if runErr != nil {
		failIfBoundedCommandTimedOut(ctx, t, "quickstart smoke script", runErr, rawOut)
		return nil, nil, string(rawOut), runErr
	}
	curls, rerr := readRecordedInvocations(recDir, "curl")
	if rerr != nil {
		t.Fatalf("reading curl records: %v", rerr)
	}
	bqs, rerr = readRecordedInvocations(recDir, "bq")
	if rerr != nil {
		t.Fatalf("reading bq records: %v", rerr)
	}
	return curls, bqs, string(rawOut), nil
}

func runQuickstartSmokeScript(t *testing.T, lang, script string, extraEnv []string) (curls []recordedInvocation, bqs []recordedInvocation) {
	t.Helper()
	curls, bqs, out, err := runQuickstartSmokeScriptRaw(t, lang, script, extraEnv)
	if err != nil {
		t.Fatalf("smoke script (%s) failed: %v\noutput:\n%s", lang, err, out)
	}
	return curls, bqs
}

// bqArgsHaveStringParam reports whether bq query argv contains a STRING query
// parameter for name with value wantVal, accepting both BigQuery CLI's empty
// default type (`name::val`) and explicit STRING type (`name:STRING:val`,
// case-insensitive), in either `--parameter=...` or `--parameter ...` form.
func bqArgsHaveStringParam(args []string, name, wantVal string) bool {
	matchesSpec := func(spec string) bool {
		prefix := name + ":"
		if !strings.HasPrefix(spec, prefix) {
			return false
		}
		typ, val, ok := strings.Cut(spec[len(prefix):], ":")
		if !ok {
			return false
		}
		return (typ == "" || strings.EqualFold(typ, "STRING")) && val == wantVal
	}
	for i := 0; i < len(args); i++ {
		if spec, ok := strings.CutPrefix(args[i], "--parameter="); ok {
			if matchesSpec(spec) {
				return true
			}
		} else if args[i] == "--parameter" && i+1 < len(args) {
			if matchesSpec(args[i+1]) {
				return true
			}
		}
	}
	return false
}

func assertValidAuthHeaderArgs(t *testing.T, args []string, wantHeader string) {
	t.Helper()
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-H" && args[i+1] == wantHeader {
			return
		}
	}
	t.Errorf("curl args %q missing exact -H %q pair", args, wantHeader)
}

// toggleBQParamStringType flips each matched BigQuery parameter independently
// along exact 2-cycles (`""` <-> `"STRING"`, `"string"` <-> `"String"`, leaving
// any other non-canonical casing fixed) so the transform is strictly
// self-inverse (`f(f(s)) == s`) even on mixed-spelling / mixed-case guides.
func toggleBQParamStringType(s string) string {
	return bqParamToggleRE.ReplaceAllStringFunc(s, func(match string) string {
		m := bqParamToggleRE.FindStringSubmatch(match)
		if m == nil {
			return match
		}
		typ := strings.TrimSuffix(strings.TrimPrefix(match, m[1]), m[2])
		switch typ {
		case "":
			return m[1] + "STRING" + m[2]
		case "STRING":
			return m[1] + m[2]
		case "string":
			return m[1] + "String" + m[2]
		case "String":
			return m[1] + "string" + m[2]
		default:
			return match
		}
	})
}

// toggleBQParamFlagSeparator flips each `--parameter="` / `--parameter "` match
// independently so the transform is strictly self-inverse even on mixed docs.
func toggleBQParamFlagSeparator(s string) string {
	return bqParamSepToggleRE.ReplaceAllStringFunc(s, func(match string) string {
		if match == `--parameter="` {
			return `--parameter "`
		}
		return `--parameter="`
	})
}

func TestBQParamTogglesAreSelfInverseOnMixedSpellings(t *testing.T) {
	mixedTypes := `--parameter="trace_id:STRING:$SPAN_TRACE_ID" --parameter="span_id::$SPAN_ID" --parameter "trace_id:string:$LOG_TRACE_ID" --parameter "span_id:String:$LOG_SPAN_ID"`
	once := toggleBQParamStringType(mixedTypes)
	if once == mixedTypes {
		t.Fatal("toggleBQParamStringType produced no-op on mixed input")
	}
	if twice := toggleBQParamStringType(once); twice != mixedTypes {
		t.Fatalf("toggleBQParamStringType not self-inverse on mixed input:\n got: %s\nwant: %s", twice, mixedTypes)
	}
	for _, want := range []string{
		`--parameter="trace_id::$SPAN_TRACE_ID"`,
		`--parameter="span_id:STRING:$SPAN_ID"`,
		`--parameter "trace_id:String:$LOG_TRACE_ID"`,
		`--parameter "span_id:string:$LOG_SPAN_ID"`,
	} {
		if !strings.Contains(once, want) {
			t.Fatalf("toggleBQParamStringType missing %s in toggled output: %s", want, once)
		}
	}

	mixedSep := `--parameter="trace_id::$SPAN_TRACE_ID" --parameter "span_id::$SPAN_ID"`
	sepOnce := toggleBQParamFlagSeparator(mixedSep)
	if sepOnce == mixedSep {
		t.Fatal("toggleBQParamFlagSeparator produced no-op on mixed input")
	}
	if sepTwice := toggleBQParamFlagSeparator(sepOnce); sepTwice != mixedSep {
		t.Fatalf("toggleBQParamFlagSeparator not self-inverse on mixed input:\n got: %s\nwant: %s", sepTwice, mixedSep)
	}
}

func TestQuickstartHelmSkipAndSignalsLogsGuidance(t *testing.T) {
	t.Run("smoke_comments_and_prose_helm_first_and_negated", func(t *testing.T) {
		rejectComments := []string{
			"# Helm Track B: skip the trace POST.\n",
			"# Helm Track B:\n# skip the trace POST.\n",
			"# Track A (skip on Helm Track B and standalone/Compose Track B):\n",
			"# Track A & Helm Track B (skip /v1/traces):\n",
			"# Skip the trace POST (Helm Track B only).\n",
			"# Helm Track B — omit /v1/traces.\n",
			"# Helm Track B: skip.\n",
			"# Skip — Helm Track B only.\n",
			"# Helm Track B: skip this.\n",
			"# For Helm Track B, skip the first curl.\n",
			"curl -fsS -H 'Content-Type: application/json' --data-binary @- \"$OTLP_HTTP_URL/v1/traces\" <<EOF  # Skip the trace POST on Helm Track B.\n{\"resourceSpans\":[]}\nEOF\n",
			"bq query --project_id=\"$BQ_PROJECT\" \"SELECT 1\" # Helm Track B: skip the span query.\n",
			"echo \"see <<EOF\"\n# Skip the trace POST on Helm Track B.\n",
			"cat <<< word\n# Skip the trace POST on Helm Track B.\n",
		}
		for _, c := range rejectComments {
			if !smokeCommentTellsHelmToSkipTraces(c) {
				t.Errorf("smokeCommentTellsHelmToSkipTraces(%q) = false, want true", c)
			}
		}
		acceptComments := []string{
			"# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):\n",
			"# Track A & Helm Track B (never skip on Helm; skip only on standalone/Compose Track B):\n",
			"# Never skip on Helm Track B (skip only on standalone/Compose).\n",
			"# Skip the trace POST (not for Helm; standalone only).\n",
			"# For Helm Track B, do not skip /v1/traces.\n",
			"# Don't omit /v1/traces on Helm.\n",
			"# For Helm/GKE, skip the port-forward if the endpoint is already reachable.\n",
			"# For Helm/GKE, skip the port-forward step if the endpoint is already reachable.\n",
			"curl -fsS -H 'Content-Type: application/json' --data-binary @- \"$OTLP_HTTP_URL/v1/traces\" <<EOF  # Skip the port-forward on Helm if reachable.\n{\"note\":\"# Skip the trace POST on Helm Track B.\"}\nEOF\n",
			"cat <<\\EOF\n# Skip the trace POST on Helm Track B.\nEOF\n",
			"echo \"# Skip the trace POST on Helm Track B.\"\n",
		}
		for _, c := range acceptComments {
			if smokeCommentTellsHelmToSkipTraces(c) {
				t.Errorf("smokeCommentTellsHelmToSkipTraces(%q) = true, want false", c)
			}
		}
		for _, badProse := range []string{
			"For Helm Track B, skip /v1/traces and the otel_spans_dedup query.",
			"Helm Track B skips /v1/traces and the otel_spans_dedup query.",
			"Skip the trace POST (Helm Track B only).",
			"For Helm Track B, skip validation.",
			"For Helm Track B, skip the smoke check.",
			"For Helm Track B, omit spans.",
			"For Helm Track B, skip metrics.",
			"For Helm Track B, skip this.",
			"For Helm Track B, skip the first curl.",
			"For Helm Track B, skip `curl`.",
			"On Helm Track B, the trace POST should be skipped.",
			"On Helm Track B, the trace POST should be skipped when validating logs.",
			"On Helm Track B, /v1/traces can be omitted.",
			"Skip the trace POST on Helm rather than standalone Compose.",
			"Helm Track B is logs-only. Skip the trace POST.",
			"For Helm Track B, run logs-only validation; skip the trace POST.",
			"On Helm, all three pipelines are enabled, but skip the trace POST.",
			"For all deployments, skip `/v1/traces`.",
			"Helm Track B is covered below. For both tracks, skip the trace POST.",
			"Unlike standalone Compose, Helm Track B is logs-only. Skip the trace POST.",
			"Helm Track B is logs-only. Send the smoke payload (skip `/v1/traces`).",
			"Unlike Track A you must skip /v1/traces on Helm, and query logs.",
			"Compared to Track A you can skip the trace POST on Helm, then check logs.",
			"Helm wires traces, logs, and metrics — skip the trace POST.",
			"Helm wires traces, logs, and metrics -- skip the trace POST.",
			"On GKE, skip the trace POST.",
			"On Kubernetes / GKE, skip /v1/traces.",
			"On Helm, do not send the trace POST.",
			"On GKE, don't post /v1/traces.",
			"On GKE, avoid sending spans.",
			"On Helm, do not run the otel_spans_dedup query.",
			"On GKE, the trace POST should not be sent.",
			"On GKE, you do not need to send the trace POST.",
			"On GKE, don't need to post /v1/traces.",
			"On Helm, there is no need to send /v1/traces.",
			"On GKE, do not manually send the trace POST.",
			"On GKE, do not need to manually send /v1/traces.",
			"On GKE, do not send traces to the collector.",
			"On GKE, do not send traces to BigQuery.",
			"On GKE, do not send the trace POST to /v1/traces.",
			"On GKE, do not send traces to port 4318.",
			"On GKE, do not send traces to port 4317 or port 4318.",
			"On GKE, do not send traces to port 4318 or port 4317.",
			"On GKE, do not send traces over gRPC or HTTP.",
			"On GKE, do not send traces over HTTP or over gRPC.",
			"On GKE, do not send traces to port 4317 or to the collector.",
			"On GKE, do not send traces to the gRPC port or BigQuery.",
			"On GKE, do not send traces to the OTLP/HTTP endpoint or to the gRPC port.",
			"On GKE, do not send traces to the HTTP endpoint or to port 4317.",
			"On GKE, no traces should be sent.",
			"On Helm, no trace POST should be sent.",
			"On Helm, no `/v1/traces` POST should be sent.",
			"On GKE, no `otel_spans_dedup` query should be run.",
			"On GKE, no HTTP trace POST needs to be sent.",
			"On GKE, no spans must be emitted.",
		} {
			if !textTellsHelmToSkipTraces(badProse) {
				t.Errorf("textTellsHelmToSkipTraces(%q) = false, want true", badProse)
			}
		}
		for _, goodProse := range []string{
			"Never skip /v1/traces on Helm Track B.",
			"Do not skip /v1/traces on Helm; skip only on standalone Compose.",
			"Helm doesn't skip /v1/traces.",
			"On GKE, send the trace POST.",
			"On GKE, traces should be sent.",
			"On GKE, do not send the HTTP trace POST to the gRPC port.",
			"On GKE, do not send collector traces to the gRPC port.",
			"On GKE, do not send OTLP/HTTP traces to port 4317.",
			"On GKE, do not send HTTP traces to port 4317.",
			"On GKE, do not send OTLP/HTTP traces to port 4317 on the collector.",
			"On GKE, do not send HTTP traces to :4317.",
			"On GKE, do not send HTTP trace payloads over gRPC.",
			"On GKE, do not post /v1/traces to the wrong endpoint.",
			"On GKE, HTTP traces should not be sent to the gRPC port.",
			"On GKE, no traces should be sent to the gRPC port.",
			"On Helm, do not skip the trace POST.",
			"On GKE, do not omit the trace POST.",
			"On GKE, never avoid sending spans.",
			"On GKE, do not avoid posting /v1/traces.",
			"On Helm, do not run bq-otel-validate -signals=logs.",
			"On GKE, do not run kubectl port-forward if already exposed.",
			"Skip the trace POST on standalone Compose, not for Kubernetes / GKE.",
			"Skip the trace POST on standalone Compose, not for Helm or GKE.",
			"Skip the trace POST on standalone Compose, not for Helm and Kubernetes.",
			"GKE wires traces, logs, and metrics — skip the trace POST on standalone Compose.",
			"Helm wires traces, logs, and metrics — skip the trace POST on standalone Compose.",
			"Unlike Helm, standalone Compose is logs-only. Skip the trace POST.",
			"Skip the trace POST on standalone Compose, unlike Helm.",
			"Skip the trace POST on standalone Compose, compared to Helm.",
			"Skip the trace POST on standalone Compose, as opposed to Helm.",
			"On Helm Track B, avoid skipping traces.",
			"Avoid skipping /v1/traces on Helm.",
			"On Helm Track B, the trace POST should not be skipped.",
			"On Helm Track B, the trace POST must never be skipped.",
			"Skip the trace POST on standalone Compose rather than Helm.",
			"Skip the trace POST on standalone Compose instead of Helm.",
			"Skip the trace POST (rather than Helm).",
			"Skip `/v1/traces` and the `otel_spans_dedup` query on that logs-only config, not Helm.",
			"Skip the trace POST (not Helm).",
			"Skip the trace POST — not Helm.",
			"Run the trace POST on Helm, but skip it on standalone Compose.",
			"For Helm Track B, forward port 4318. On standalone Compose, skip the trace POST.",
			"For Helm Track B, forward port 4318. Skip the trace POST on Track B, not Helm.",
			"For Helm/GKE, skip the port-forward if the endpoint is already reachable.",
			"For Helm/GKE, skip the port-forward step if the endpoint is already reachable.",
			"For Helm/GKE, skip the port-forward if the endpoint is already reachable before sending the trace POST.",
			"On Helm/GKE, skip kubectl port-forward when an Ingress exposes :4318.",
			"On Helm/GKE, the port-forward can be skipped if the endpoint is already reachable.",
			"On Helm/GKE, the port-forward can be skipped.",
			"Skip the port-forward (Helm/GKE only if already reachable).",
		} {
			if textTellsHelmToSkipTraces(goodProse) {
				t.Errorf("textTellsHelmToSkipTraces(%q) = true, want false", goodProse)
			}
		}
	})

	t.Run("signals_logs_multiline_em_dash_and_negated", func(t *testing.T) {
		rejectTexts := []string{
			"# For Helm Track B (values-high-volume-logs.yaml)\n# add -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"# Standalone or Helm Track B — add -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"For Helm Track B, pass -signals=logs.\n",
			"For Helm Track B, pass -signals logs.\n",
			"Do not use -signals=logs on Compose; for Helm Track B add -signals=logs.\n",
			"Do not use -signals=logs for Track A, but do use -signals=logs for Helm Track B.\n",
			"Do not use -signals logs for Track A, but do use -signals logs for Helm Track B.\n",
			"Never add -signals=logs for Track A — for Helm Track B add -signals=logs.\n",
			"Track A is not for Helm; add -signals=logs for Helm Track B.\n",
			"Do not forget to add -signals=logs for Helm.\n",
			"Do not forget to add -signals logs for Helm.\n",
			"Don't fail to pass -signals=logs on Helm Track B.\n",
			"Never neglect to include -signals=logs for Helm.\n",
			"Do not omit -signals=logs for Helm.\n",
			"Do not skip -signals=logs on Helm.\n",
			"Do not use -signals=logs on Track A, but use it on Helm Track B.\n",
			"Pass -signals=logs for Helm Track B, whereas -quarantine=false does not apply to Helm.\n",
			"Pass -signals=logs for Helm Track B (note -quarantine=false does not apply to Helm).\n",
			"For Helm Track B, set -quarantine=false, and add -signals=logs.\n",
			"Use Helm Track B, and pass -signals=logs.\n",
			"On Helm Track B, wait 30s, and run bq-otel-validate -signals=logs.\n",
			"On Helm, all three pipelines are enabled, but use -signals=logs for validation.\n",
			"On Helm, all three pipelines are enabled — use -signals=logs for validation.\n",
			"Pass -signals=logs for Helm rather than standalone Compose.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (On Helm, all three pipelines are enabled, but use -signals=logs for validation).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics, but pass -signals=logs on Helm).\n",
			"# Do not use -signals=logs on Track A (On Helm, all three pipelines are enabled, but use -signals=logs for validation).\n",
			"For Helm Track B, run logs-only validation (`-signals=logs`).\n",
			"Use Helm Track B (pass -signals=logs).\n",
			"For Helm Track B, run logs-only validation; pass -signals=logs.\n",
			"For Helm Track B, run logs-only validation. Pass -signals=logs.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (also use this flag on Helm, which wires traces, logs, and metrics).\n",
			"For all deployments, pass -signals=logs.\n",
			"For Helm Track B, check the views. For all deployments, pass -signals=logs.\n",
			"Unlike standalone Compose, Helm Track B is logs-only. Pass -signals=logs.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs. Also use this flag on Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs; also use this flag on Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs. On Helm Track B, use it too.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (do not use this flag on Track A, but use it on Helm).\n",
			"Unlike Track A you should pass -signals=logs on Helm, then inspect BigQuery.\n",
			"As opposed to Track A pass -signals=logs on Helm, then verify.\n",
			"On Helm, do not omit -signals=logs.\n",
			"Never skip -signals=logs on Helm.\n",
			"Do not run without -signals=logs on Helm.\n",
			"Never validate without -signals=logs on Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (do not omit it on Helm).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs. Do not omit this flag on Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (never skip this flag on Helm).\n",
			"On Kubernetes / GKE, pass -signals=logs.\n",
			"For GKE Track B, add -signals=logs.\n",
		}
		for _, txt := range rejectTexts {
			if !sectionRecommendsSignalsLogsForHelm(txt) {
				t.Errorf("sectionRecommendsSignalsLogsForHelm(%q) = false, want true", txt)
			}
		}
		acceptTexts := []string{
			"# Standalone / Docker Compose Track B (logs-only) or a logs-only auto_create sandbox: add -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (GKE always wires traces, logs, and metrics).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Kubernetes / GKE always wires traces, logs, and metrics).\n",
			"GKE always wires traces, logs, and metrics — add -signals=logs on standalone Compose.\n",
			"# Pass -signals=logs for standalone Compose, not for Kubernetes / GKE.\n",
			"# Pass -signals=logs for standalone Compose, not for Helm or GKE.\n",
			"# Pass -signals=logs for standalone Compose, not for Helm and Kubernetes.\n",
			"# Pass -signals=logs for standalone Compose (-signals=logs does not apply to Helm or GKE).\n",
			"# On GKE, omit -signals=logs.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics; do not use -signals=logs for Helm).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (do not use this flag on Helm, while standalone Compose requires it).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (omit -signals=logs on Helm).\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (omit it on Helm).\n",
			"# On Helm, omit -signals=logs.\n",
			"Omit -signals=logs for Helm.\n",
			"Skip -signals=logs on Helm.\n",
			"Run validation without -signals=logs on Helm.\n",
			"# Add -signals=logs for standalone Compose, unlike Helm.\n",
			"# Add -signals=logs for standalone Compose, compared to Helm.\n",
			"-signals=logs is not for all deployments; use it only on standalone Compose.\n",
			"Not all deployments are logs-only: pass -signals=logs on standalone Compose.\n",
			"Pass -checks=views on standalone (also use this flag on Helm). Do not pass -signals=logs on Helm.\n",
			"# Add -signals=logs for these logs-only deployments, not Helm.\n",
			"# Add -signals=logs for standalone Compose (not Helm).\n",
			"# Add -signals=logs for standalone Compose — not Helm.\n",
			"# Add -signals=logs for standalone Compose, rather than Helm.\n",
			"For Helm Track B, forward port 4318. For standalone / Docker Compose Track B, pass -signals=logs.\n",
			"For Helm Track B, forward port 4318. Pass -signals=logs for logs-only deployments, not Helm.\n",
			"# Standalone / Docker Compose Track B (logs-only): add -signals=logs (do not use this flag on Helm, which wires traces, logs, and metrics).\n",
			"# Do not add -signals=logs.\n",
			"# Do not add -signals=logs for Helm.\n",
			"# Do not add -signals logs for Helm.\n",
			"# Do not pass the -signals=logs flag for Helm.\n",
			"# Do not use -signals=logs for Helm (Helm always wires traces, logs, and metrics).\n",
			"# Do not use -signals logs for Helm Track B.\n",
			"# Avoid -signals=logs for Helm.\n",
			"# Avoid using -signals=logs on Helm Track B.\n",
			"# For Helm Track B, pass -signals=logs,traces,metrics.\n",
			"# Never pass -signals=logs on Helm Track B.\n",
			"# Pass -signals=logs for standalone Compose, not for Helm.\n",
			"# Pass -signals=logs for standalone Compose rather than Helm.\n",
			"# Pass -signals=logs for standalone Compose instead of Helm.\n",
			"# Pass -signals=logs for standalone Compose, whereas Helm always wires traces, logs, and metrics.\n",
			"# Helm always wires traces, logs, and metrics, whereas standalone Compose uses -signals=logs.\n",
			"# Do not use -signals=logs on Track A, and do not use it on Helm Track B.\n",
			"# Do not use -signals=logs on Track A, and avoid it on Helm Track B.\n",
			"Note that the Helm chart always renders `logs`, `metrics`, and `traces` pipelines — with `bigquery.autoCreateTables: false`, Helm with `values-high-volume-logs.yaml` still expects all three signal tables provisioned, so logs-only validation (`-signals=logs`) applies to the standalone / Docker Compose merged config.\n",
		}
		for _, txt := range acceptTexts {
			if sectionRecommendsSignalsLogsForHelm(txt) {
				t.Errorf("sectionRecommendsSignalsLogsForHelm(%q) = true, want false", txt)
			}
		}
	})

	t.Run("negative_three_signal_phrasing_rejected", func(t *testing.T) {
		for _, neg := range []string{
			"The Helm chart renders logs only, not traces and metrics.",
			"Helm wires only logs, without traces or metrics.",
			"Helm drops traces and skips metrics, sending logs.",
			"Helm does not wire all three pipelines.",
			"Helm doesn't render all three tables.",
			"Helm never enables all three signal pipelines.",
			"Helm cannot wire all three pipelines.",
			"The Helm chart renders logs instead of traces and metrics.",
			"The Helm chart renders logs rather than traces and metrics.",
			"Helm wires traces and metrics, but not logs.",
			"Helm wires traces and metrics without logs.",
			"Helm wires traces and metrics, excluding logs.",
			"Do not skip traces on Helm.",
			"GKE renders logs only, not traces and metrics.",
			"Kubernetes does not wire all three pipelines.",
		} {
			if textMentionsHelmThreeSignals(neg) {
				t.Errorf("textMentionsHelmThreeSignals(%q) = true, want false", neg)
			}
		}
		for _, pos := range []string{
			"The Helm chart always renders `logs`, `metrics`, and `traces` pipelines.",
			"Helm always wires traces, logs, and metrics.",
			"(GKE always wires traces, logs, and metrics)",
			"(Kubernetes / GKE always wires traces, logs, and metrics)",
			"GKE always wires traces, logs, and metrics — add -signals=logs on standalone Compose.",
			"GKE wires traces, logs, and metrics — skip the trace POST on standalone Compose.",
			"Helm always wires traces, logs, and metrics. Do not skip traces on Helm.",
			"Helm always wires traces, logs, and metrics, so do not skip traces on Helm.",
			"Helm always wires all three pipelines and does not skip traces.",
			"Helm always wires all three pipelines; avoid skipping traces on Helm.",
		} {
			if !textMentionsHelmThreeSignals(pos) {
				t.Errorf("textMentionsHelmThreeSignals(%q) = false, want true", pos)
			}
		}
	})

	t.Run("terraform_service_account_id_extraction_precedence", func(t *testing.T) {
		proseOnly := "Optional: pass `-var=\"service_account_id=ignored-prose\"` to rename.\n```bash\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(proseOnly, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("prose-only -var unexpectedly overrode default GSA: got=%q probs=%v, want otel-collector", got, probs)
		}
		tfvarsOnly := "```hcl\nservice_account_id = \"from-tfvars\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfvarsOnly, "", "otel-collector"); got != "from-tfvars" || len(probs) != 0 {
			t.Errorf("tfvars service_account_id = %q probs=%v, want from-tfvars", got, probs)
		}
		cliWins := tfvarsOnly + "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=from-cli\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(cliWins, "", "otel-collector"); got != "from-cli" || len(probs) != 0 {
			t.Errorf("CLI -var precedence over tfvars = %q probs=%v, want from-cli", got, probs)
		}
		secondaryIgnored := "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=primary-sa\"\n```\n```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=secondary-sa\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(secondaryIgnored, "", "otel-collector"); got != "primary-sa" || len(probs) != 0 {
			t.Errorf("secondary terraform apply overrode primary SA: got=%q probs=%v, want primary-sa", got, probs)
		}
		bqSAAssigned := "```bash\nexport BQ_SA=\"otel-collector-v1\"\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=$BQ_SA\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(bqSAAssigned, "", "otel-collector"); got != "otel-collector-v1" || len(probs) != 0 {
			t.Errorf("assigned BQ_SA in primary terraform block = %q probs=%v, want otel-collector-v1", got, probs)
		}
		bqSAUnassigned := "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=$BQ_SA\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(bqSAUnassigned, "", "otel-collector"); got != "$BQ_SA" || len(probs) != 0 {
			t.Errorf("unassigned BQ_SA in primary terraform block = %q probs=%v, want $BQ_SA", got, probs)
		}
		tfVarExport := "```bash\nexport TF_VAR_service_account_id=telemetry-prod\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarExport, "", "otel-collector"); got != "telemetry-prod" || len(probs) != 0 {
			t.Errorf("export TF_VAR_service_account_id = %q probs=%v, want telemetry-prod", got, probs)
		}
		tfVarInline := "```bash\nTF_VAR_service_account_id=telemetry-inline terraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarInline, "", "otel-collector"); got != "telemetry-inline" || len(probs) != 0 {
			t.Errorf("inline TF_VAR_service_account_id = %q probs=%v, want telemetry-inline", got, probs)
		}
		tfVarUnexported := "```bash\nTF_VAR_service_account_id=telemetry-local\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarUnexported, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("bare unexported TF_VAR_service_account_id should not override default GSA: got=%q probs=%v, want otel-collector", got, probs)
		}
		tfVarAssignedThenExported := "```bash\nTF_VAR_service_account_id=telemetry-exported\nexport TF_VAR_service_account_id\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarAssignedThenExported, "", "otel-collector"); got != "telemetry-exported" || len(probs) != 0 {
			t.Errorf("assigned then bare-exported TF_VAR_service_account_id = %q probs=%v, want telemetry-exported", got, probs)
		}
		tfVarExportDashN := "```bash\nexport TF_VAR_service_account_id=telemetry-prod\nexport -n TF_VAR_service_account_id\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarExportDashN, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("export -n TF_VAR_service_account_id should unexport back to default: got=%q probs=%v", got, probs)
		}
		tfVarUnset := "```bash\nexport TF_VAR_service_account_id=telemetry-prod\nunset TF_VAR_service_account_id\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarUnset, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("unset TF_VAR_service_account_id should clear back to default: got=%q probs=%v", got, probs)
		}
		for _, tc := range []struct {
			name string
			doc  string
		}{
			{
				name: "single_quoted_tf_var_bq_sa",
				doc:  "```bash\nexport TF_VAR_service_account_id='$BQ_SA'\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n",
			},
			{
				name: "single_quoted_tf_var_after_bq_sa_assign",
				doc:  "```bash\nBQ_SA=telemetry-prod\nexport TF_VAR_service_account_id='$BQ_SA'\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n",
			},
			{
				name: "single_quoted_cli_var_bq_sa",
				doc:  "```bash\nterraform -chdir=deploy/terraform apply -var='service_account_id=$BQ_SA'\n```\n",
			},
			{
				name: "escaped_dollar_tf_var_after_bq_sa_assign",
				doc:  "```bash\nBQ_SA=telemetry-prod\nexport TF_VAR_service_account_id=\"\\$BQ_SA\"\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n",
			},
			{
				name: "indirect_two_step_single_quoted_tf_var",
				doc:  "```bash\nMY_SA='$BQ_SA'\nexport TF_VAR_service_account_id=\"$MY_SA\"\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n",
			},
			{
				name: "indirect_two_step_single_quoted_cli_var",
				doc:  "```bash\nMY_SA='$BQ_SA'\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=$MY_SA\"\n```\n",
			},
		} {
			if _, probs := extractTerraformServiceAccountID(tc.doc, "", "otel-collector"); len(probs) == 0 {
				t.Errorf("%s should fail closed on single-quoted shell variable", tc.name)
			}
		}
		tfHeredocIgnored := "```bash\ncat <<'EOF' >/dev/null\nexport TF_VAR_service_account_id=from-heredoc\nEOF\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfHeredocIgnored, "", "otel-collector"); got != "otel-collector" || len(probs) != 0 {
			t.Errorf("export inside heredoc body should be ignored: got=%q probs=%v", got, probs)
		}
		tfVarPrecedence := "```bash\nexport TF_VAR_service_account_id=from-env\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=from-cli\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(tfVarPrecedence, "", "otel-collector"); got != "from-cli" || len(probs) != 0 {
			t.Errorf("CLI -var precedence over TF_VAR = %q probs=%v, want from-cli", got, probs)
		}
		unknownVarFile := "```bash\nterraform -chdir=deploy/terraform apply -var-file=prod.tfvars\n```\n"
		if _, probs := extractTerraformServiceAccountID(unknownVarFile, "", "otel-collector"); len(probs) == 0 {
			t.Error("external -var-file without explicit -var override should fail closed")
		}
		unknownVarFileOverridden := "```bash\nterraform -chdir=deploy/terraform apply -var-file=prod.tfvars -var=\"service_account_id=from-cli\"\n```\n"
		if got, probs := extractTerraformServiceAccountID(unknownVarFileOverridden, "", "otel-collector"); got != "from-cli" || len(probs) != 0 {
			t.Errorf("-var override after external -var-file = %q probs=%v, want from-cli", got, probs)
		}
		unresolvedEnv := "```bash\nexport TF_VAR_service_account_id=\"$UNKNOWN_SA\"\nterraform -chdir=deploy/terraform apply -var=\"project_id=$BQ_PROJECT\"\n```\n"
		if _, probs := extractTerraformServiceAccountID(unresolvedEnv, "", "otel-collector"); len(probs) == 0 {
			t.Error("unresolved TF_VAR_service_account_id variable should fail closed")
		}
		// Repo-local -var-file reading, left-to-right CLI precedence, -chdir priority,
		// and non-literal / empty .tfvars fail-closed checks.
		tmpDir := t.TempDir()
		tfSubdir := filepath.Join(tmpDir, "deploy", "terraform")
		if err := os.MkdirAll(tfSubdir, 0o755); err != nil {
			t.Fatalf("creating temp deploy/terraform dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, "custom.tfvars"), []byte("service_account_id = \"from-root\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp root tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "custom.tfvars"), []byte("service_account_id = \"from-chdir\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp chdir tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "nonliteral.tfvars"), []byte("service_account_id = var.custom_sa\n"), 0o600); err != nil {
			t.Fatalf("writing temp nonliteral tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "empty.tfvars"), []byte("service_account_id = \"\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp empty tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "bad.tfvars.json"), []byte(`{"service_account_id": ""}`), 0o600); err != nil {
			t.Fatalf("writing temp bad json tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tfSubdir, "commented.tfvars"), []byte("/* service_account_id = var.ignored */\nservice_account_id = \"comment-safe\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp commented tfvars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, "root-only.tfvars"), []byte("service_account_id = \"from-root-only\"\n"), 0o600); err != nil {
			t.Fatalf("writing temp root-only tfvars: %v", err)
		}
		// -chdir=deploy/terraform must resolve deploy/terraform/custom.tfvars strictly under -chdir.
		repoVarFile := "```bash\nterraform -chdir=deploy/terraform apply -var-file=custom.tfvars\n```\n"
		if got, probs := extractTerraformServiceAccountID(repoVarFile, tmpDir, "otel-collector"); got != "from-chdir" || len(probs) != 0 {
			t.Errorf("repo-local -chdir -var-file = %q probs=%v, want from-chdir", got, probs)
		}
		// A relative -var-file present ONLY at repo root must NOT be resolved via repo-root fallback when -chdir is set.
		rootOnlyWithChdir := "```bash\nterraform -chdir=deploy/terraform apply -var-file=root-only.tfvars\n```\n"
		if _, probs := extractTerraformServiceAccountID(rootOnlyWithChdir, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("-chdir=deploy/terraform -var-file=root-only.tfvars should fail closed when file exists only at repo root")
		}
		// Explicit relative traversal `../../root-only.tfvars` from -chdir=deploy/terraform stays inside repoRoot and resolves.
		relativeParentFromChdir := "```bash\nterraform -chdir=deploy/terraform apply -var-file=../../root-only.tfvars\n```\n"
		if got, probs := extractTerraformServiceAccountID(relativeParentFromChdir, tmpDir, "otel-collector"); got != "from-root-only" || len(probs) != 0 {
			t.Errorf("-chdir=deploy/terraform -var-file=../../root-only.tfvars = %q probs=%v, want from-root-only", got, probs)
		}
		// Left-to-right: later -var-file overrides earlier -var.
		varThenVarFile := "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=first-sa\" -var-file=custom.tfvars\n```\n"
		if got, probs := extractTerraformServiceAccountID(varThenVarFile, tmpDir, "otel-collector"); got != "from-chdir" || len(probs) != 0 {
			t.Errorf("-var followed by repo-local -var-file = %q probs=%v, want from-chdir", got, probs)
		}
		// Left-to-right: unreadable external -var-file AFTER -var must fail closed.
		varThenUnknownVarFile := "```bash\nterraform -chdir=deploy/terraform apply -var=\"service_account_id=otel-collector\" -var-file=prod.tfvars\n```\n"
		if _, probs := extractTerraformServiceAccountID(varThenUnknownVarFile, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("-var followed by external unreadable -var-file must fail closed")
		}
		// Non-literal or empty .tfvars / .tfvars.json must fail closed.
		for _, badFile := range []string{"nonliteral.tfvars", "empty.tfvars", "bad.tfvars.json"} {
			badDoc := "```bash\nterraform -chdir=deploy/terraform apply -var-file=" + badFile + "\n```\n"
			if _, probs := extractTerraformServiceAccountID(badDoc, tmpDir, "otel-collector"); len(probs) == 0 {
				t.Errorf("%s should fail closed", badFile)
			}
		}
		// Block-commented non-literal assignment must not taint a valid literal assignment.
		commentedDoc := "```bash\nterraform -chdir=deploy/terraform apply -var-file=commented.tfvars\n```\n"
		if got, probs := extractTerraformServiceAccountID(commentedDoc, tmpDir, "otel-collector"); got != "comment-safe" || len(probs) != 0 {
			t.Errorf("commented.tfvars = %q probs=%v, want comment-safe", got, probs)
		}
	})

	t.Run("helm_install_target_values_files_and_upgrade_install_equals", func(t *testing.T) {
		tmpDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmpDir, "custom-sa.yaml"), []byte("serviceAccount:\n  name: from-values-ksa\n"), 0o600); err != nil {
			t.Fatalf("writing temp values file: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, "no-sa.yaml"), []byte("replicaCount: 2\n"), 0o600); err != nil {
			t.Fatalf("writing temp values file: %v", err)
		}
		withValuesSA := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -f custom-sa.yaml\n```\n"
		rel, ns, sa, probs := extractHelmInstallTarget(withValuesSA, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "from-values-ksa" || len(probs) != 0 {
			t.Errorf("values file serviceAccount.name = (%q, %q, %q, %v), want (otel-collector, \"\", from-values-ksa, nil)", rel, ns, sa, probs)
		}
		withNoSAValues := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --values=no-sa.yaml\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(withNoSAValues, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("values file without serviceAccount.name = (%q, %q, %q, %v), want (otel-collector, \"\", \"\", nil)", rel, ns, sa, probs)
		}
		externalValues := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -f missing-values.yaml\n```\n"
		if _, _, _, probs := extractHelmInstallTarget(externalValues, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("external unreadable -f values file without --set serviceAccount.name should fail closed")
		}
		externalValuesWithSet := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -f missing-values.yaml --set serviceAccount.name=override-ksa\n```\n"
		rel, _, sa, probs = extractHelmInstallTarget(externalValuesWithSet, tmpDir, "otel-collector")
		if rel != "otel-collector" || sa != "override-ksa" || len(probs) != 0 {
			t.Errorf("external values file overridden by --set = (%q, %q, %v), want (otel-collector, override-ksa, nil)", rel, sa, probs)
		}
		// Multi-entry --set-json (comma-separated top-level key=jsonValue pairs).
		setJSONMultiKey := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-json 'replicaCount=2,serviceAccount.name=\"json-ksa\"'\n```\n"
		rel, _, sa, probs = extractHelmInstallTarget(setJSONMultiKey, tmpDir, "otel-collector")
		if rel != "otel-collector" || sa != "json-ksa" || len(probs) != 0 {
			t.Errorf("multi-entry --set-json serviceAccount.name = (%q, %q, %v), want (otel-collector, json-ksa, nil)", rel, sa, probs)
		}
		setJSONMultiObj := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-json 'bigquery.dataset=\"otel\",serviceAccount={\"name\":\"json-obj-ksa\",\"create\":true}'\n```\n"
		rel, _, sa, probs = extractHelmInstallTarget(setJSONMultiObj, tmpDir, "otel-collector")
		if rel != "otel-collector" || sa != "json-obj-ksa" || len(probs) != 0 {
			t.Errorf("multi-entry --set-json serviceAccount object = (%q, %q, %v), want (otel-collector, json-obj-ksa, nil)", rel, sa, probs)
		}
		setJSONBad := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-json 'replicaCount=2,serviceAccount={\"name\":\"unclosed'\n```\n"
		if _, _, _, probs := extractHelmInstallTarget(setJSONBad, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("malformed/unbalanced --set-json should fail closed")
		}
		upgradeInstallEquals := "```bash\nhelm upgrade --install=true telemetry deploy/helm/bigquery-otel-collector -n telemetry-ns\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(upgradeInstallEquals, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "telemetry-ns" || sa != "" || len(probs) != 0 {
			t.Errorf("helm upgrade --install=true = (%q, %q, %q, %v), want (telemetry, telemetry-ns, \"\", nil)", rel, ns, sa, probs)
		}
		attachedShortNS := "```bash\nhelm install telemetry deploy/helm/bigquery-otel-collector -nobservability\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(attachedShortNS, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "observability" || sa != "" || len(probs) != 0 {
			t.Errorf("helm install -nobservability = (%q, %q, %q, %v), want (telemetry, observability, \"\", nil)", rel, ns, sa, probs)
		}
		noHooksNotNamespace := "```bash\nhelm install telemetry deploy/helm/bigquery-otel-collector --no-hooks\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(noHooksNotNamespace, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("helm install --no-hooks must not be parsed as -n flag: got (%q, %q, %q, %v)", rel, ns, sa, probs)
		}
		upgradeInstallFalse := "```bash\nhelm upgrade --install=false telemetry deploy/helm/bigquery-otel-collector -n telemetry-ns\n```\n"
		rel, ns, _, _ = extractHelmInstallTarget(upgradeInstallFalse, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" {
			t.Errorf("helm upgrade --install=false should not be treated as install: got (%q, %q)", rel, ns)
		}
		helmNSEnvExport := "```bash\nexport HELM_NAMESPACE=observability\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvExport, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "observability" || sa != "" || len(probs) != 0 {
			t.Errorf("export HELM_NAMESPACE = (%q, %q, %q, %v), want (otel-collector, observability, \"\", nil)", rel, ns, sa, probs)
		}
		helmNSEnvInline := "```bash\nHELM_NAMESPACE=observability helm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvInline, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "observability" || sa != "" || len(probs) != 0 {
			t.Errorf("inline HELM_NAMESPACE = (%q, %q, %q, %v), want (otel-collector, observability, \"\", nil)", rel, ns, sa, probs)
		}
		helmNSEnvOverriddenByFlag := "```bash\nexport HELM_NAMESPACE=observability\nhelm install otel-collector deploy/helm/bigquery-otel-collector -n telemetry-ns\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvOverriddenByFlag, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "telemetry-ns" || sa != "" || len(probs) != 0 {
			t.Errorf("-n flag precedence over HELM_NAMESPACE = (%q, %q, %q, %v), want (otel-collector, telemetry-ns, \"\", nil)", rel, ns, sa, probs)
		}
		helmNSEnvUnexported := "```bash\nHELM_NAMESPACE=observability\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvUnexported, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("bare unexported HELM_NAMESPACE should not override default namespace: got (%q, %q, %q, %v)", rel, ns, sa, probs)
		}
		helmNSEnvUnset := "```bash\nexport HELM_NAMESPACE=observability\nunset HELM_NAMESPACE\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmNSEnvUnset, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("unset HELM_NAMESPACE should clear back to default namespace: got (%q, %q, %q, %v)", rel, ns, sa, probs)
		}
		helmHeredocIgnored := "```bash\ncat <<'EOF' >/dev/null\nexport HELM_NAMESPACE=from-heredoc\nEOF\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(helmHeredocIgnored, tmpDir, "otel-collector")
		if rel != "otel-collector" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("export HELM_NAMESPACE inside heredoc body should be ignored: got (%q, %q, %q, %v)", rel, ns, sa, probs)
		}
		for _, tc := range []struct {
			name string
			doc  string
		}{
			{
				name: "single_quoted_helm_namespace_env",
				doc:  "```bash\nexport HELM_NAMESPACE='$GKE_NAMESPACE'\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n",
			},
			{
				name: "single_quoted_helm_namespace_env_after_ns_assign",
				doc:  "```bash\nNS=observability\nexport HELM_NAMESPACE='$NS'\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n",
			},
			{
				name: "single_quoted_helm_n_flag",
				doc:  "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -n '$GKE_NAMESPACE'\n```\n",
			},
			{
				name: "single_quoted_helm_set_sa",
				doc:  "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set 'serviceAccount.name=$GKE_KSA'\n```\n",
			},
			{
				name: "escaped_dollar_helm_n_flag",
				doc:  "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector -n \"\\$GKE_NAMESPACE\"\n```\n",
			},
			{
				name: "indirect_two_step_single_quoted_helm_namespace_env",
				doc:  "```bash\nNS='$GKE_NAMESPACE'\nexport HELM_NAMESPACE=\"$NS\"\nhelm install otel-collector deploy/helm/bigquery-otel-collector\n```\n",
			},
			{
				name: "indirect_two_step_single_quoted_helm_n_flag",
				doc:  "```bash\nNS='$GKE_NAMESPACE'\nhelm install otel-collector deploy/helm/bigquery-otel-collector -n \"$NS\"\n```\n",
			},
			{
				name: "unresolved_dynamic_chart_var",
				doc:  "```bash\nhelm install telemetry \"$UNKNOWN_CHART\"\n```\n",
			},
			{
				name: "single_quoted_chart_var",
				doc:  "```bash\nCHART=deploy/helm/bigquery-otel-collector\nhelm install telemetry '$CHART'\n```\n",
			},
			{
				name: "single_quoted_embedded_chart_prefix",
				doc:  "```bash\nhelm install telemetry '$REPO_ROOT/deploy/helm/bigquery-otel-collector'\n```\n",
			},
			{
				name: "unresolved_embedded_chart_prefix",
				doc:  "```bash\nhelm install telemetry \"$UNKNOWN_ROOT/deploy/helm/bigquery-otel-collector\"\n```\n",
			},
		} {
			if _, _, _, probs := extractHelmInstallTarget(tc.doc, tmpDir, "otel-collector"); len(probs) == 0 {
				t.Errorf("%s should fail closed", tc.name)
			}
		}
		// Chart path resolved from shell variable (whole-token and embedded prefix).
		chartVarDoc := "```bash\nCHART=deploy/helm/bigquery-otel-collector\nhelm install telemetry \"$CHART\"\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(chartVarDoc, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("CHART var helm install = (%q, %q, %q, %v), want (telemetry, \"\", \"\", nil)", rel, ns, sa, probs)
		}
		chartPrefixDoc := "```bash\nREPO_ROOT=.\nhelm install telemetry \"$REPO_ROOT/deploy/helm/bigquery-otel-collector\"\n```\n"
		rel, ns, sa, probs = extractHelmInstallTarget(chartPrefixDoc, tmpDir, "otel-collector")
		if rel != "telemetry" || ns != "" || sa != "" || len(probs) != 0 {
			t.Errorf("REPO_ROOT embedded chart prefix = (%q, %q, %q, %v), want (telemetry, \"\", \"\", nil)", rel, ns, sa, probs)
		}
		// Real Helm v3 MergeValues precedence: -f < --set-json < --set < --set-string < --set-file < --set-literal.
		setBeatsSetJSON := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set serviceAccount.name=from-set --set-json 'serviceAccount.name=\"from-json\"'\n```\n"
		if _, _, sa, probs := extractHelmInstallTarget(setBeatsSetJSON, tmpDir, "otel-collector"); sa != "from-set" || len(probs) != 0 {
			t.Errorf("--set should override --set-json regardless of argv order: got (%q, %v), want from-set", sa, probs)
		}
		setStringBeatsSet := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-string serviceAccount.name=from-str --set serviceAccount.name=from-set\n```\n"
		if _, _, sa, probs := extractHelmInstallTarget(setStringBeatsSet, tmpDir, "otel-collector"); sa != "from-str" || len(probs) != 0 {
			t.Errorf("--set-string should override --set regardless of argv order: got (%q, %v), want from-str", sa, probs)
		}
		setLiteralBeatsSetString := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-literal serviceAccount.name=from-lit --set-string serviceAccount.name=from-str\n```\n"
		if _, _, sa, probs := extractHelmInstallTarget(setLiteralBeatsSetString, tmpDir, "otel-collector"); sa != "from-lit" || len(probs) != 0 {
			t.Errorf("--set-literal should override --set-string regardless of argv order: got (%q, %v), want from-lit", sa, probs)
		}
		setFileBeatsSetFailsClosed := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-file serviceAccount.name=sa.txt --set serviceAccount.name=from-set\n```\n"
		if _, _, _, probs := extractHelmInstallTarget(setFileBeatsSetFailsClosed, tmpDir, "otel-collector"); len(probs) == 0 {
			t.Error("--set-file outranks --set and should fail closed")
		}
		setLiteralBeatsSetFile := "```bash\nhelm install otel-collector deploy/helm/bigquery-otel-collector --set-file serviceAccount.name=sa.txt --set-literal serviceAccount.name=from-lit\n```\n"
		if _, _, sa, probs := extractHelmInstallTarget(setLiteralBeatsSetFile, tmpDir, "otel-collector"); sa != "from-lit" || len(probs) != 0 {
			t.Errorf("--set-literal should override --set-file: got (%q, %v), want from-lit", sa, probs)
		}
	})

	t.Run("compose_detach_helper_preserves_trailing_up_comment", func(t *testing.T) {
		line := "  docker compose -f example/docker-compose.yml up -d --build # bring services up"
		if got, want := setComposeUpDetachFlag(line, ""), "  docker compose -f example/docker-compose.yml up --build # bring services up"; got != want {
			t.Errorf("setComposeUpDetachFlag(strip) =\n  %q\nwant:\n  %q", got, want)
		}
		if got, want := setComposeUpDetachFlag(line, "--detach"), "  docker compose -f example/docker-compose.yml up --detach --build # bring services up"; got != want {
			t.Errorf("setComposeUpDetachFlag(--detach) =\n  %q\nwant:\n  %q", got, want)
		}
		fgLine := "  docker compose -f example/docker-compose.yml up --build # bring services up"
		if got, want := setComposeUpDetachFlag(fgLine, "-d"), "  docker compose -f example/docker-compose.yml up -d --build # bring services up"; got != want {
			t.Errorf("setComposeUpDetachFlag(-d) =\n  %q\nwant:\n  %q", got, want)
		}
	})

	t.Run("shared_validate_command_signal_name_validation", func(t *testing.T) {
		for _, badCmd := range []string{
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=Traces,Logs,Metrics",
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=TRACES,LOGS,METRICS",
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=traces,logs,metrics,profiles",
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=",
		} {
			probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: badCmd})
			if len(probs) == 0 {
				t.Errorf("validateSharedValidateCommands(%q) = nil, want error", badCmd)
			}
		}
		goodCmd := "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs,metrics,traces"
		if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: goodCmd}); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands(%q) = %v, want nil", goodCmd, probs)
		}
		// Preceding text that mentions BOTH Helm and standalone logs-only must NOT exempt the fence.
		bothHelmAndStandalone := fencedBlock{
			lang:          "bash",
			precedingText: "Run this for both Helm and standalone logs-only deployments:",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(bothHelmAndStandalone); len(probs) == 0 {
			t.Error("validateSharedValidateCommands exempted fence introduced for both Helm and standalone logs-only deployments")
		}
		standaloneOnlyNotHelm := fencedBlock{
			lang:          "bash",
			precedingText: "Run this for standalone logs-only deployments (rather than Helm):",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(standaloneOnlyNotHelm); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected standalone-only (rather than Helm) fence: %v", probs)
		}
		allDeploymentsIntro := fencedBlock{
			lang:          "bash",
			precedingText: "For all deployments, including standalone logs-only deployments:",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(allDeploymentsIntro); len(probs) == 0 {
			t.Error("validateSharedValidateCommands exempted fence introduced for all deployments including standalone logs-only")
		}
		// Standalone-only sandbox intro using `including standalone Docker Compose` (without `all`/`both`/`every`) stays standalone-only.
		sandboxIncludingStandalone := fencedBlock{
			lang:          "bash",
			precedingText: "For logs-only sandboxes, including standalone Docker Compose:",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(sandboxIncludingStandalone); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected logs-only sandbox including standalone Compose: %v", probs)
		}
		negatedAllDeploymentsIntro := fencedBlock{
			lang:          "bash",
			precedingText: "Do not use this across all deployments — for standalone Docker Compose logs-only deployments only:",
			body:          "go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs",
		}
		if probs := validateSharedValidateCommands(negatedAllDeploymentsIntro); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected negated-all standalone-only fence: %v", probs)
		}
		singleLineCaseStandalone := fencedBlock{
			lang: "bash",
			body: `case "$COLLECTOR_MODE" in standalone) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs ;; *) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" ;; esac`,
		}
		if probs := validateSharedValidateCommands(singleLineCaseStandalone); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected single-line standalone case arm: %v", probs)
		}
		// Inverted standalone guard: then=3-signal, else=standalone logs-only must pass.
		invertedStandaloneGuard := fencedBlock{
			lang: "bash",
			body: "if [ \"$COLLECTOR_MODE\" != standalone ]; then\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n" +
				"else\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"fi\n",
		}
		if probs := validateSharedValidateCommands(invertedStandaloneGuard); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected inverted != standalone guard: %v", probs)
		}
		// Shared intro with a trailing standalone-only disclaimer must NOT exempt the shared fence.
		sharedIntroWithTrailingStandaloneDisclaimer := fencedBlock{
			lang:          "bash",
			precedingText: "Validate live tables, views, IAM, and Storage Write API reachability. Full view validation requires bigquery.jobs.create. For standalone Docker Compose logs-only deployments, add -signals=logs.",
			body:          `go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
		}
		if probs := validateSharedValidateCommands(sharedIntroWithTrailingStandaloneDisclaimer); len(probs) == 0 {
			t.Error("validateSharedValidateCommands exempted shared fence due to trailing standalone disclaimer sentence")
		}
		// Conditional shell guards scoping -signals=logs strictly to standalone/Compose must pass.
		guardedIf := fencedBlock{
			lang: "bash",
			body: "if [ \"$COLLECTOR_MODE\" = standalone ]; then\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"else\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n" +
				"fi\n",
		}
		if probs := validateSharedValidateCommands(guardedIf); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected standalone-guarded if branch: %v", probs)
		}
		// Parameter default `${COLLECTOR_MODE:-gke}` compared to `= standalone` is standalone-only.
		paramDefaultStandaloneGuard := fencedBlock{
			lang: "bash",
			body: "if [ \"${COLLECTOR_MODE:-gke}\" = standalone ]; then\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"else\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n" +
				"fi\n",
		}
		if probs := validateSharedValidateCommands(paramDefaultStandaloneGuard); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected ${COLLECTOR_MODE:-gke} = standalone guard: %v", probs)
		}
		// Direct binary invocation and `go run` with build flags, `-C`, `env` flags,
		// `command -p`, and full module/file package paths count as valid 3-signal executions.
		for _, validRun := range []string{
			`go run -tags=foo ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run -n=false ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run -exec="" ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C . run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C=. run -tags foo ./cmd/bq-otel-validate/ -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go --C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go --C=./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C ./cmd/bq-otel-validate run main.go -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go -C ./cmd run ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run -C ./cmd/bq-otel-validate . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run -C ./cmd/bq-otel-validate -tags=local . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run ./cmd/bq-otel-validate/main.go -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`go run github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-otel-validate@v0.2.0 -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env -u FOO -C /tmp ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env --unset=FOO --chdir=. ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env -S 'go run ./cmd/bq-otel-validate' -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}"'`,
			`env -S 'go\_run\_./cmd/bq-otel-validate\_-project=${BQ_PROJECT}\_-dataset=${BQ_DATASET}'`,
			`env -S 'go run ./cmd/bq-otel-validate -project=${BQ_PROJECT} -dataset=${BQ_DATASET} \c -signals=logs'`,
			`env -iS'go run ./cmd/bq-otel-validate' -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`env --split-string='FOO=1 ./bq-otel-validate' -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`command -p ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			`bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
		} {
			if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: validRun}); len(probs) != 0 {
				t.Errorf("validateSharedValidateCommands falsely rejected %q: %v", validRun, probs)
			}
		}
		// Bash `[[ ... && ... ]]` and `[[ ... || ... ]]` standalone-only and Helm-reachable guards must pass.
		for _, validDoubleBracket := range []string{
			"if [[ \"$COLLECTOR_MODE\" = standalone && \"$ENV\" = local ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ (\"$COLLECTOR_MODE\" = standalone && \"$ENV\" = local) ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ \"$COLLECTOR_MODE\" == logs-only && -n \"$BQ_DATASET\" ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ \"$COLLECTOR_MODE\" = standalone &&\n  \"$ENV\" = local ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ \"$COLLECTOR_MODE\" = standalone || \"$COLLECTOR_MODE\" = compose ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [[ \"$COLLECTOR_MODE\" = gke || \"$ENV\" != prod ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
		} {
			if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: validDoubleBracket}); len(probs) != 0 {
				t.Errorf("validateSharedValidateCommands falsely rejected valid [[ ... ]] guard: %v\n%s", probs, validDoubleBracket)
			}
		}
		// Single-line `case` with quoted whitespace subject and standalone arm must pass.
		singleLineQuotedCaseOK := fencedBlock{
			lang: "bash",
			body: `case "${COLLECTOR_MODE:-docker compose}" in standalone) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs ;; *) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" ;; esac`,
		}
		if probs := validateSharedValidateCommands(singleLineQuotedCaseOK); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected single-line quoted-whitespace case: %v", probs)
		}
		// Quoted `}` and escaped `\}` inside parameter expansion default with `= standalone` must pass.
		for _, quotedDefaultOK := range []string{
			"if [ ${COLLECTOR_MODE:-'}'} = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			"if [ \"${COLLECTOR_MODE:-\\}}\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
		} {
			if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: quotedDefaultOK}); len(probs) != 0 {
				t.Errorf("validateSharedValidateCommands falsely rejected quoted/escaped brace default guard: %v", probs)
			}
		}
		// Disjunctive Helm-reachable `[ "$COLLECTOR_MODE" = gke -o "$ENV" != prod ]` must NOT be misclassified as ExcludesHelm.
		if conditionExcludesHelm(`[ "$COLLECTOR_MODE" = gke -o "$ENV" != prod ]`) {
			t.Error(`conditionExcludesHelm([ "$COLLECTOR_MODE" = gke -o "$ENV" != prod ]) = true, want false`)
		}
		if !conditionExcludesHelm(`[ "$COLLECTOR_MODE" != gke -a "$COLLECTOR_MODE" != helm ]`) {
			t.Error(`conditionExcludesHelm([ "$COLLECTOR_MODE" != gke -a "$COLLECTOR_MODE" != helm ]) = false, want true`)
		}
		if !conditionExcludesHelm(`! [ "$COLLECTOR_MODE" = gke -o "$COLLECTOR_MODE" = helm ]`) {
			t.Error(`conditionExcludesHelm(! [ "$COLLECTOR_MODE" = gke -o "$COLLECTOR_MODE" = helm ]) = false, want true`)
		}
		helmReachableOrBranch := fencedBlock{
			lang: "bash",
			body: "if [ \"$COLLECTOR_MODE\" = gke -o \"$ENV\" != prod ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
		}
		if probs := validateSharedValidateCommands(helmReachableOrBranch); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely classified [ gke -o ENV != prod ] as excluding Helm: %v", probs)
		}
		guardedCase := fencedBlock{
			lang: "bash",
			body: "case \"$COLLECTOR_MODE\" in\n" +
				"  (standalone|compose)\n" +
				"    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"    ;;\n" +
				"  *)\n" +
				"    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n" +
				"    ;;\n" +
				"esac\n",
		}
		if probs := validateSharedValidateCommands(guardedCase); len(probs) != 0 {
			t.Errorf("validateSharedValidateCommands falsely rejected POSIX leading-paren standalone-guarded case arm: %v", probs)
		}
		// Removing the 3-signal command altogether (leaving only a standalone-gated if branch) must fail.
		onlyStandaloneBranch := fencedBlock{
			lang: "bash",
			body: "if [ \"$COLLECTOR_MODE\" = standalone ]; then\n" +
				"  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n" +
				"fi\n",
		}
		if probs := validateSharedValidateCommands(onlyStandaloneBranch); len(probs) == 0 {
			t.Error("validateSharedValidateCommands failed to reject shared fence with zero non-standalone three-signal commands")
		}
		// Putting -signals=logs in else, negated `[ ! ... ]`, disjunctive `||` / `-o`, or fallthrough `;&` must fail.
		for _, tc := range []struct {
			name string
			body string
		}{
			{
				name: "else_branch",
				body: "if [ \"$COLLECTOR_MODE\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\n",
			},
			{
				name: "negated_not_equal",
				body: "if [ \"$COLLECTOR_MODE\" != standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "negated_bang_inside_brackets",
				body: "if [ ! \"$COLLECTOR_MODE\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "disjunctive_or_double_pipe",
				body: "if [ \"$COLLECTOR_MODE\" = standalone ] || [ \"$COLLECTOR_MODE\" = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "disjunctive_test_dash_o",
				body: "if [ \"$COLLECTOR_MODE\" = standalone -o \"$COLLECTOR_MODE\" = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "case_fallthrough_from_non_standalone",
				body: "case \"$COLLECTOR_MODE\" in\n  gke)\n    echo gke\n    ;&\n  standalone)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\n  *)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n    ;;\nesac\n",
			},
			{
				name: "case_subshell_spoofing_standalone_arm_inside_default",
				body: "case \"$COLLECTOR_MODE\" in\n  *)\n    (echo compose | grep standalone)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\nesac\n",
			},
			{
				name: "single_line_case_helm_arm_narrowed_signals",
				body: `case "$COLLECTOR_MODE" in helm) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs ;; *) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" ;; esac`,
			},
			{
				name: "not_helm_guard_earns_no_three_signal_credit",
				body: "if [ \"$COLLECTOR_MODE\" != helm ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "not_gke_guard_earns_no_three_signal_credit",
				body: "if [ \"$COLLECTOR_MODE\" != gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "double_negated_standalone_guard_else_not_standalone_only",
				body: "if [ ! \"$COLLECTOR_MODE\" != standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\n",
			},
			{
				name: "conjunctive_dash_a_negated_standalone_guard_else_not_standalone_only",
				body: "if [ \"$COLLECTOR_MODE\" != standalone -a \"$ENV\" = prod ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\n",
			},
			{
				name: "param_default_standalone_compared_to_gke_must_not_allow_signals_logs",
				body: "if [ \"${COLLECTOR_MODE:-standalone}\" = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "unrecognized_condition_fails_safe_as_helm_reachable",
				body: "if [ -f /tmp/standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "go_build_validator_does_not_count_as_running_three_signal_validation",
				body: "go build ./cmd/bq-otel-validate\n",
			},
			{
				name: "go_build_with_output_flag_does_not_count_as_running_validator",
				body: "go build -o ./bq-otel-validate ./cmd/bq-otel-validate\n",
			},
			{
				name: "go_vet_validator_does_not_count_as_running_validator",
				body: "go vet ./cmd/bq-otel-validate\n",
			},
			{
				name: "go_test_compile_only_does_not_count_as_running_validator",
				body: "go test -c ./cmd/bq-otel-validate\n",
			},
			{
				name: "go_list_validator_does_not_count_as_running_validator",
				body: "go list ./cmd/bq-otel-validate\n",
			},
			{
				name: "command_dash_v_does_not_count_as_running_validator",
				body: "command -v ./bq-otel-validate\n",
			},
			{
				name: "command_dash_V_does_not_count_as_running_validator",
				body: "command -V bq-otel-validate\n",
			},
			{
				name: "command_dash_pv_does_not_count_as_running_validator",
				body: "command -pv bq-otel-validate\n",
			},
			{
				name: "env_value_flags_with_signals_logs_rejected",
				body: `env -u FOO -C /tmp ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "go_dash_C_run_main_go_with_signals_logs_rejected",
				body: `go -C . run ./cmd/bq-otel-validate/main.go -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "go_run_module_version_with_signals_logs_rejected",
				body: `go run github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/cmd/bq-otel-validate@v0.2.0 -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "case_arm_standalone_or_gke_rejected",
				body: "case \"$COLLECTOR_MODE\" in\n  standalone-or-gke)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\n  *)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n    ;;\nesac\n",
			},
			{
				name: "case_arm_standalone_or_k8s_rejected",
				body: "case \"$COLLECTOR_MODE\" in\n  standalone|k8s)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\n  *)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n    ;;\nesac\n",
			},
			{
				name: "single_line_case_quoted_whitespace_default_gke_arm_rejected",
				body: `case "${COLLECTOR_MODE:-docker compose}" in gke) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs ;; *) go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" ;; esac`,
			},
			{
				name: "param_expansion_single_quoted_brace_default_gke_rejected",
				body: "if [ ${COLLECTOR_MODE:-'}'} = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "param_expansion_escaped_brace_default_gke_rejected",
				body: "if [ \"${COLLECTOR_MODE:-\\}}\" = gke ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "compound_not_gke_and_not_helm_earns_no_three_signal_credit",
				body: "if [ \"$COLLECTOR_MODE\" != gke -a \"$COLLECTOR_MODE\" != helm ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "compound_gke_or_not_prod_with_signals_logs_rejected",
				body: "if [ \"$COLLECTOR_MODE\" = gke -o \"$ENV\" != prod ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "double_bracket_not_gke_and_not_helm_earns_no_three_signal_credit",
				body: "if [[ \"$COLLECTOR_MODE\" != gke && \"$COLLECTOR_MODE\" != helm ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "double_bracket_standalone_or_gke_with_signals_logs_rejected",
				body: "if [[ \"$COLLECTOR_MODE\" = standalone || \"$COLLECTOR_MODE\" = gke ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "double_bracket_standalone_or_local_with_signals_logs_rejected",
				body: "if [[ \"$COLLECTOR_MODE\" = standalone || \"$ENV\" = local ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "param_expansion_colon_plus_alt_value_fails_safe",
				body: "if [ \"${COLLECTOR_MODE:+standalone}\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "param_expansion_plus_alt_value_fails_safe",
				body: "if [ \"${COLLECTOR_MODE+standalone}\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "bare_go_run_package_path_rejected",
				body: `go run cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_dash_C_bare_package_path_rejected",
				body: `go -C ./cmd/bq-otel-validate run cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_dash_C_dot_with_signals_logs_rejected",
				body: `go -C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "go_dash_C_cmd_subdir_with_signals_logs_rejected",
				body: `go -C ./cmd run ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET" -signals=logs`,
			},
			{
				name: "go_run_dry_run_dash_n_does_not_count_as_running_validator",
				body: `go run -n ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_run_dry_run_double_dash_n_does_not_count_as_running_validator",
				body: `go run --n ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_run_dry_run_dash_n_equals_true_does_not_count_as_running_validator",
				body: `go run -n=true ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "env_dash_S_with_signals_logs_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}" -signals=logs'`,
			},
			{
				name: "env_dash_S_unbraced_var_exits_125_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"'`,
			},
			{
				name: "env_dash_S_default_modifier_exits_125_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT:-fallback}" -dataset="${BQ_DATASET}"'`,
			},
			{
				name: "env_dash_S_backslash_underscore_signals_logs_rejected",
				body: `env -S 'go\_run\_./cmd/bq-otel-validate\_-project=${BQ_PROJECT}\_-dataset=${BQ_DATASET}\_-signals=logs'`,
			},
			{
				name: "env_dash_S_positional_dollar1_exits_125_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project=$1 -dataset=otel'`,
			},
			{
				name: "env_dash_S_trailing_dollar_exits_125_rejected",
				body: `env -S 'go run ./cmd/bq-otel-validate -project=$ -dataset=otel'`,
			},
			{
				name: "env_dash_S_inner_single_quoted_braced_var_rejected",
				body: `env -S "go run ./cmd/bq-otel-validate -project='\${BQ_PROJECT}' -dataset='\${BQ_DATASET}'"`,
			},
			{
				name: "env_split_string_equals_with_signals_logs_rejected",
				body: `env --split-string='FOO=1 ./bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}" -signals=logs'`,
			},
			{
				name: "env_attached_iS_with_signals_logs_rejected",
				body: `env -iS'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}" -signals=logs'`,
			},
			{
				name: "env_attached_iS_unbraced_var_rejected",
				body: `env -iS'go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"'`,
			},
			{
				name: "go_run_tags_before_dash_C_rejected",
				body: `go run -tags=local -C ./cmd/bq-otel-validate . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_double_dash_C_before_and_after_run_rejected",
				body: `go -C . run -C ./cmd/bq-otel-validate . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_double_dash_C_before_run_rejected",
				body: `go -C . -C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "non_deployment_var_validation_profile_logs_only_rejected",
				body: "if [[ \"$VALIDATION_PROFILE\" == logs-only && -n \"$BQ_DATASET\" ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "case_non_deployment_var_validation_profile_logs_only_rejected",
				body: "case \"$VALIDATION_PROFILE\" in\n  logs-only)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\n    ;;\n  *)\n    go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n    ;;\nesac\n",
			},
			{
				name: "multiline_double_bracket_and_not_gke_not_helm_earns_no_credit",
				body: "if [[ \"$COLLECTOR_MODE\" != gke &&\n  \"$COLLECTOR_MODE\" != helm ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "multiline_double_bracket_or_standalone_or_gke_rejected",
				body: "if [[ \"$COLLECTOR_MODE\" = standalone ]] ||\n  [[ \"$COLLECTOR_MODE\" = gke ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi\ngo run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
			{
				name: "go_run_exec_wrapper_does_not_count_as_running_validator",
				body: `go run -exec true ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_run_exec_equals_wrapper_does_not_count_as_running_validator",
				body: `go run -exec=true ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "go_run_double_dash_exec_wrapper_does_not_count_as_running_validator",
				body: `go run --exec=echo ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
			},
			{
				name: "double_bracket_unspaced_negated_paren_group_earns_no_credit",
				body: "if [[ !(\"$COLLECTOR_MODE\" == helm || \"$COLLECTOR_MODE\" == gke) ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "double_bracket_quote_glued_close_brackets_earns_no_credit",
				body: "if [[ \"$X\" != \"a\"]] && \"$COLLECTOR_MODE\" != helm && \"$COLLECTOR_MODE\" != gke ]]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi\n",
			},
			{
				name: "leading_bang_double_bracket_and_and_earns_no_credit",
				body: "! [[ \"$COLLECTOR_MODE\" = helm || \"$COLLECTOR_MODE\" = gke ]] && go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\n",
			},
		} {
			if probs := validateSharedValidateCommands(fencedBlock{lang: "bash", body: tc.body}); len(probs) == 0 {
				t.Errorf("validateSharedValidateCommands(%s) = nil, want error", tc.name)
			}
		}
		// Standalone affirmative check must accept double-negated standalone guidance (`do not run without -signals=logs`).
		if !sectionAffirmativelyShowsSignalsLogsForStandalone("# Standalone / Docker Compose Track B (logs-only): do not run without -signals=logs (Helm always wires traces, logs, and metrics).\n") {
			t.Error("sectionAffirmativelyShowsSignalsLogsForStandalone falsely rejected double-negated 'do not run without -signals=logs'")
		}
		// Standalone affirmative check must reject negated standalone guidance (do not pass / omit / without).
		for _, neg := range []string{
			"# Standalone / Docker Compose Track B (logs-only): do not pass -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"# Standalone / Docker Compose Track B (logs-only): omit -signals=logs (Helm always wires traces, logs, and metrics).\n",
			"# Standalone / Docker Compose Track B (logs-only): run without -signals=logs (Helm always wires traces, logs, and metrics).\n",
		} {
			if sectionAffirmativelyShowsSignalsLogsForStandalone(neg) {
				t.Errorf("sectionAffirmativelyShowsSignalsLogsForStandalone(%q) = true, want false", neg)
			}
		}
	})
}

func TestQuickstartGKEStaticValidation(t *testing.T) {
	validCmd := `gcloud iam service-accounts add-iam-policy-binding "otel-collector@$BQ_PROJECT.iam.gserviceaccount.com" --role=roles/iam.workloadIdentityUser --member="serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]"`
	if probs := validateGKEBindingStaticCmd(validCmd, "otel-collector", "otel-collector", "", "", "-sa"); len(probs) != 0 {
		t.Fatalf("valid static GKE command rejected: %v", probs)
	}
	// Trailing shell comment must not be parsed as extra positional arguments.
	withComment := validCmd + ` # grant Workload Identity binding`
	if probs := validateGKEBindingStaticCmd(withComment, "otel-collector", "otel-collector", "", "", "-sa"); len(probs) != 0 {
		t.Fatalf("valid static GKE command with trailing shell comment rejected: %v", probs)
	}
	// Concrete `default` namespace must be accepted when helm install passes explicit `-n default`,
	// and rejected when helm install omits `-n`/`--namespace` (kubeconfig context namespace is unknown).
	defaultNSOK := strings.Replace(validCmd, "[<namespace>/<release>-sa]", "[default/otel-collector-sa]", 1)
	if probs := validateGKEBindingStaticCmd(defaultNSOK, "otel-collector", "otel-collector", "default", "", "-sa"); len(probs) != 0 {
		t.Fatalf("concrete default namespace rejected when helm sets explicit -n default: %v", probs)
	}
	for _, tc := range []struct {
		name      string
		cmd       string
		release   string
		namespace string
		saName    string
		wantSubs  string
	}{
		{
			name:      "default_namespace_rejected_when_helm_omits_namespace",
			cmd:       defaultNSOK,
			release:   "otel-collector",
			namespace: "",
			wantSubs:  "--member =",
		},
		{
			name:     "prefixed_not_otel_collector_sa",
			cmd:      strings.Replace(validCmd, "otel-collector@", "not-otel-collector@", 1),
			release:  "otel-collector",
			wantSubs: "must target exact GCP service account",
		},
		{
			name:     "prefixed_prod_otel_collector_sa",
			cmd:      strings.Replace(validCmd, "otel-collector@", "prod-otel-collector@", 1),
			release:  "otel-collector",
			wantSubs: "must target exact GCP service account",
		},
		{
			name:     "account_flag_decoy_hiding_wrong_target_sa",
			cmd:      `gcloud iam service-accounts add-iam-policy-binding --account "otel-collector@$BQ_PROJECT.iam.gserviceaccount.com" "wrong-sa@$BQ_PROJECT.iam.gserviceaccount.com" --role=roles/iam.workloadIdentityUser --member="serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]"`,
			release:  "otel-collector",
			wantSubs: "must target exact GCP service account",
		},
		{
			name:     "missing_service_account_member_prefix",
			cmd:      strings.Replace(validCmd, "serviceAccount:$GKE_PROJECT", "$GKE_PROJECT", 1),
			release:  "otel-collector",
			wantSubs: "must start with serviceAccount:",
		},
		{
			name:     "mismatched_concrete_ksa_after_release_rename",
			cmd:      strings.Replace(validCmd, "[<namespace>/<release>-sa]", "[<namespace>/otel-collector-sa]", 1),
			release:  "my-otel",
			wantSubs: "--member =",
		},
		{
			name:      "mismatched_namespace_when_helm_sets_namespace",
			cmd:       strings.Replace(validCmd, "[<namespace>/<release>-sa]", "[wrong-ns/telemetry-sa]", 1),
			release:   "telemetry",
			namespace: "telemetry-ns",
			wantSubs:  "--member =",
		},
		{
			name:      "stale_release_sa_rejected_when_serviceAccount_name_overridden",
			cmd:       strings.Replace(validCmd, "[<namespace>/<release>-sa]", "[telemetry-ns/telemetry-sa]", 1),
			release:   "telemetry",
			namespace: "telemetry-ns",
			saName:    "custom-ksa",
			wantSubs:  "--member =",
		},
		{
			name:     "second_invalid_member_flag_rejected",
			cmd:      validCmd + ` --member="allUsers"`,
			release:  "otel-collector",
			wantSubs: "must target a .svc.id.goog[...] member",
		},
		{
			name:     "second_wrong_ksa_member_flag_rejected",
			cmd:      validCmd + ` --member="serviceAccount:$GKE_PROJECT.svc.id.goog[default/wrong-sa]"`,
			release:  "otel-collector",
			wantSubs: "--member =",
		},
		{
			name:     "second_invalid_role_flag_rejected",
			cmd:      validCmd + ` --role=roles/owner`,
			release:  "otel-collector",
			wantSubs: "must pass --role=roles/iam.workloadIdentityUser",
		},
		{
			name:      "default_namespace_rejected_when_helm_sets_explicit_namespace",
			cmd:       strings.Replace(validCmd, "[<namespace>/<release>-sa]", "[default/telemetry-sa]", 1),
			release:   "telemetry",
			namespace: "telemetry-ns",
			wantSubs:  "--member =",
		},
		{
			name:     "single_quoted_member_var_rejected_statically",
			cmd:      strings.Replace(validCmd, `--member="serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]"`, `--member='serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]'`, 1),
			release:  "otel-collector",
			wantSubs: "wraps shell variable expansion in single quotes",
		},
		{
			name:     "single_quoted_gsa_var_rejected_statically",
			cmd:      strings.Replace(validCmd, `"otel-collector@$BQ_PROJECT.iam.gserviceaccount.com"`, `'otel-collector@$BQ_PROJECT.iam.gserviceaccount.com'`, 1),
			release:  "otel-collector",
			wantSubs: "wraps shell variable expansion in single quotes",
		},
		{
			name:     "escaped_dollar_gsa_var_rejected_statically",
			cmd:      strings.Replace(validCmd, `"otel-collector@$BQ_PROJECT.iam.gserviceaccount.com"`, `"otel-collector@\$BQ_PROJECT.iam.gserviceaccount.com"`, 1),
			release:  "otel-collector",
			wantSubs: "wraps shell variable expansion in single quotes",
		},
		{
			name:     "escaped_dollar_member_var_rejected_statically",
			cmd:      strings.Replace(validCmd, `--member="serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]"`, `--member="serviceAccount:\$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]"`, 1),
			release:  "otel-collector",
			wantSubs: "wraps shell variable expansion in single quotes",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probs := validateGKEBindingStaticCmd(tc.cmd, "otel-collector", tc.release, tc.namespace, tc.saName, "-sa")
			if !slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("validateGKEBindingStaticCmd(%s) = %v, want substring %q", tc.name, probs, tc.wantSubs)
			}
		})
	}
	renamedOK := strings.Replace(validCmd, "[<namespace>/<release>-sa]", "[telemetry-ns/telemetry-sa]", 1)
	if probs := validateGKEBindingStaticCmd(renamedOK, "otel-collector", "telemetry", "telemetry-ns", "", "-sa"); len(probs) != 0 {
		t.Fatalf("renamed Helm release + namespace concrete KSA rejected: %v", probs)
	}
	customKSAOK := strings.Replace(validCmd, "[<namespace>/<release>-sa]", "[telemetry-ns/custom-ksa]", 1)
	if probs := validateGKEBindingStaticCmd(customKSAOK, "otel-collector", "telemetry", "telemetry-ns", "custom-ksa", "-sa"); len(probs) != 0 {
		t.Fatalf("custom serviceAccount.name KSA rejected: %v", probs)
	}
	// Malformed unclosed `${GKE_NAMESPACE` must NOT expand or pass static validation.
	unclosedBrace := strings.Replace(validCmd, "[<namespace>/<release>-sa]", "[${GKE_NAMESPACE/otel-collector-sa]", 1)
	nsEnv := guideShellEnv{vars: map[string]string{"GKE_NAMESPACE": "observability"}}
	if probs := validateGKEBindingStaticCmdWithEnv(unclosedBrace, "otel-collector", "otel-collector", "observability", "", "-sa", nsEnv); len(probs) == 0 {
		t.Fatal("malformed unclosed ${GKE_NAMESPACE unexpectedly passed static validation")
	}
	// Static (OS-independent / Windows-safe) check must reject variables that captured
	// bare `$GKE_PROJECT` before `GKE_PROJECT` was defaulted (including transitively),
	// and accept variables assigned after `GKE_PROJECT="${GKE_PROJECT:=$BQ_PROJECT}"`.
	memberCmd := strings.Replace(validCmd, `--member="serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]"`, `--member="$MEMBER"`, 1)
	premEnv := guideShellEnv{}
	applyShellEnvStatements("export MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"\nexport GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"\n", &premEnv, false)
	if probs := validateGKEBindingStaticCmdWithEnv(memberCmd, "otel-collector", "otel-collector", "", "", "-sa", premEnv); !slices.ContainsFunc(probs, func(p string) bool {
		return strings.Contains(p, "captured $GKE_PROJECT before GKE_PROJECT was defaulted")
	}) {
		t.Fatalf("static check did not reject premature MEMBER before GKE_PROJECT default: %v", probs)
	}
	transitiveEnv := guideShellEnv{}
	applyShellEnvStatements("export POOL=\"$GKE_PROJECT.svc.id.goog\"\nexport MEMBER=\"serviceAccount:$POOL[<namespace>/<release>-sa]\"\nexport GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"\n", &transitiveEnv, false)
	if probs := validateGKEBindingStaticCmdWithEnv(memberCmd, "otel-collector", "otel-collector", "", "", "-sa", transitiveEnv); !slices.ContainsFunc(probs, func(p string) bool {
		return strings.Contains(p, "captured $GKE_PROJECT before GKE_PROJECT was defaulted")
	}) {
		t.Fatalf("static check did not reject transitive premature POOL -> MEMBER before GKE_PROJECT default: %v", probs)
	}
	afterDefaultEnv := guideShellEnv{}
	applyShellEnvStatements("export GKE_PROJECT=\"${GKE_PROJECT:=$BQ_PROJECT}\"\nexport MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"\n", &afterDefaultEnv, false)
	if probs := validateGKEBindingStaticCmdWithEnv(memberCmd, "otel-collector", "otel-collector", "", "", "-sa", afterDefaultEnv); len(probs) != 0 {
		t.Fatalf("static check falsely rejected MEMBER assigned after GKE_PROJECT:=$BQ_PROJECT: %v", probs)
	}
	// Empty fallback `GKE_PROJECT="${GKE_PROJECT:-}"` must NOT mark GKE_PROJECT defined.
	emptyFallbackEnv := guideShellEnv{}
	applyShellEnvStatements("export GKE_PROJECT=\"${GKE_PROJECT:-}\"\nexport MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"\n", &emptyFallbackEnv, false)
	if probs := validateGKEBindingStaticCmdWithEnv(memberCmd, "otel-collector", "otel-collector", "", "", "-sa", emptyFallbackEnv); !slices.ContainsFunc(probs, func(p string) bool {
		return strings.Contains(p, "captured $GKE_PROJECT before GKE_PROJECT was defaulted")
	}) {
		t.Fatalf("static check did not reject empty fallback GKE_PROJECT=${GKE_PROJECT:-} before MEMBER: %v", probs)
	}
	// Single `export A=... B="$A..."` expands all args against the pre-export env
	// (matching live bash/sh), so GKE_PROJECT is still unset when MEMBER expands.
	singleExportEnv := guideShellEnv{}
	applyShellEnvStatements("export GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\" MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"\n", &singleExportEnv, false)
	if probs := validateGKEBindingStaticCmdWithEnv(memberCmd, "otel-collector", "otel-collector", "", "", "-sa", singleExportEnv); !slices.ContainsFunc(probs, func(p string) bool {
		return strings.Contains(p, "captured $GKE_PROJECT before GKE_PROJECT was defaulted")
	}) {
		t.Fatalf("static check did not reject single-export GKE_PROJECT + MEMBER simultaneous expansion: %v", probs)
	}
	// Bare assignment list `GKE_PROJECT=... MEMBER="$GKE_PROJECT..."` (no `export`)
	// assigns left-to-right in both live bash and sh.
	bareMultiEnv := guideShellEnv{}
	applyShellEnvStatements("GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\" MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"\n", &bareMultiEnv, false)
	if probs := validateGKEBindingStaticCmdWithEnv(memberCmd, "otel-collector", "otel-collector", "", "", "-sa", bareMultiEnv); len(probs) != 0 {
		t.Fatalf("static check falsely rejected bare left-to-right GKE_PROJECT + MEMBER assignment: %v", probs)
	}
	// Unreachable/unknown conditional `if [ "${NEVER_SET:-}" = 1 ]` must NOT count as
	// defining GKE_PROJECT before MEMBER.
	unreachableCondEnv := guideShellEnv{}
	applyShellEnvStatements("if [ \"${NEVER_SET:-}\" = 1 ]; then export GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"; fi\nexport MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"\n", &unreachableCondEnv, false)
	if probs := validateGKEBindingStaticCmdWithEnv(memberCmd, "otel-collector", "otel-collector", "", "", "-sa", unreachableCondEnv); !slices.ContainsFunc(probs, func(p string) bool {
		return strings.Contains(p, "captured $GKE_PROJECT before GKE_PROJECT was defaulted")
	}) {
		t.Fatalf("static check did not reject MEMBER after unreachable conditional GKE_PROJECT default: %v", probs)
	}
	// Disjunctive `if [ -z "${GKE_PROJECT:-}" ] || [ -n "$BQ_PROJECT" ]` overwrites a
	// set GKE_PROJECT and must flag unconditionalGKEProjBQ.
	disjCondEnv := guideShellEnv{}
	applyShellEnvStatements("if [ -z \"${GKE_PROJECT:-}\" ] || [ -n \"$BQ_PROJECT\" ]; then export GKE_PROJECT=\"$BQ_PROJECT\"; fi\n", &disjCondEnv, false)
	if !disjCondEnv.unconditionalGKEProjBQ || disjCondEnv.gkeProjectDefined {
		t.Fatalf("disjunctive if [ -z GKE_PROJECT ] || [ -n BQ_PROJECT ] misclassified: unconditional=%v defined=%v", disjCondEnv.unconditionalGKEProjBQ, disjCondEnv.gkeProjectDefined)
	}
	liveMap := map[string]string{"BQ_PROJECT": "bq-proj"}
	if got := expandLiveShellVars("${GKE_PROJECT:=$BQ_PROJECT}", liveMap); got != "bq-proj" || liveMap["GKE_PROJECT"] != "bq-proj" {
		t.Fatalf("expandLiveShellVars(:=) = %q (live[GKE_PROJECT]=%q), want bq-proj", got, liveMap["GKE_PROJECT"])
	}
}

type shellTokenSpan struct {
	text  string
	start int
	end   int
}

// scanSingleShellCommandTokensWithSpans tokenizes one logical shell command
// starting at startIdx in src (stopping at the first unquoted command
// terminator `\n`, `;`, `&`, or `|`, while honoring quotes, escapes, and
// trailing `\` line continuations) and returns each token's unquoted text and
// exact `[start, end)` byte span in src.
func scanSingleShellCommandTokensWithSpans(src string, startIdx int) []shellTokenSpan {
	var tokens []shellTokenSpan
	var cur strings.Builder
	inToken := false
	tokStart := -1
	inSingle := false
	inDouble := false
	escaped := false
	flush := func(end int) {
		if inToken {
			tokens = append(tokens, shellTokenSpan{text: cur.String(), start: tokStart, end: end})
			cur.Reset()
			inToken = false
			tokStart = -1
		}
	}
	for i := startIdx; i < len(src); i++ {
		c := src[i]
		if escaped {
			if c == '\n' {
				escaped = false
				continue
			}
			if c == '\r' && i+1 < len(src) && src[i+1] == '\n' {
				i++
				escaped = false
				continue
			}
			if !inToken {
				inToken = true
				tokStart = i - 1
			}
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				if i+1 < len(src) && (src[i+1] == '"' || src[i+1] == '\\' || src[i+1] == '$' || src[i+1] == '`' || src[i+1] == '\n' || src[i+1] == '\r') {
					escaped = true
				} else {
					cur.WriteByte(c)
				}
			case '"':
				inDouble = false
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\\':
			if i+1 < len(src) && (src[i+1] == '\n' || (src[i+1] == '\r' && i+2 < len(src) && src[i+2] == '\n')) {
				flush(i)
				escaped = true
			} else {
				if !inToken {
					inToken = true
					tokStart = i
				}
				escaped = true
			}
		case '\'':
			if !inToken {
				inToken = true
				tokStart = i
			}
			inSingle = true
		case '"':
			if !inToken {
				inToken = true
				tokStart = i
			}
			inDouble = true
		case ' ', '\t':
			flush(i)
		case '#':
			if !inToken {
				return tokens
			}
			cur.WriteByte(c)
		case '\n', '\r', ';', '&', '|':
			flush(i)
			return tokens
		default:
			if !inToken {
				inToken = true
				tokStart = i
			}
			cur.WriteByte(c)
		}
	}
	flush(len(src))
	return tokens
}

// findGKEBindingPositionalGSAToken locates the `gcloud iam service-accounts add-iam-policy-binding`
// logical command in text (skipping `gcloudBindingValueFlags` and `\` line
// continuations) and returns the command start byte offset, its positional GSA
// token span, and the byte offset of `--` (or -1 if none preceded the positional).
func findGKEBindingPositionalGSAToken(text string) (cmdStart int, posTok shellTokenSpan, ddStart int, found bool) {
	valueFlags := make(map[string]bool, len(gcloudBindingValueFlags))
	for _, f := range gcloudBindingValueFlags {
		valueFlags[f] = true
	}
	searchFrom := 0
	for searchFrom < len(text) {
		rel := strings.Index(text[searchFrom:], "gcloud")
		if rel < 0 {
			return -1, shellTokenSpan{}, -1, false
		}
		pos := searchFrom + rel
		searchFrom = pos + len("gcloud")
		// Ensure `gcloud` starts a shell command (line start or after `;`/`&`/`|`,
		// not inside a Markdown prose sentence or `#` comment).
		lineStart := strings.LastIndexByte(text[:pos], '\n') + 1
		prefix := strings.TrimSpace(text[lineStart:pos])
		if prefix != "" && !strings.HasSuffix(prefix, ";") && !strings.HasSuffix(prefix, "&&") && !strings.HasSuffix(prefix, "||") {
			continue
		}
		if strings.HasPrefix(prefix, "#") {
			continue
		}
		toks := scanSingleShellCommandTokensWithSpans(text, pos)
		if len(toks) < 5 || toks[0].text != "gcloud" || toks[1].text != "iam" || toks[2].text != "service-accounts" || toks[3].text != "add-iam-policy-binding" {
			continue
		}
		endFlags := false
		dd := -1
		for i := 4; i < len(toks); i++ {
			tok := toks[i]
			if !endFlags {
				if tok.text == "--" {
					endFlags = true
					dd = tok.start
					continue
				}
				if strings.HasPrefix(tok.text, "-") {
					if !strings.Contains(tok.text, "=") && valueFlags[tok.text] && i+1 < len(toks) {
						i++
					}
					continue
				}
			}
			return pos, tok, dd, true
		}
	}
	return -1, shellTokenSpan{}, -1, false
}

// extractGKEBindingToGSAVar rewrites the positional GSA token of the logical
// `gcloud iam service-accounts add-iam-policy-binding` command into `"$GSA_EMAIL"`
// and prepends a `GSA_EMAIL=<orig>` assignment right before the command, working
// across single-line and multi-line `\`-continued command layouts.
func extractGKEBindingToGSAVar(text string) string {
	cmdStart, tok, _, found := findGKEBindingPositionalGSAToken(text)
	if !found {
		return text
	}
	origRaw := text[tok.start:tok.end]
	lineStart := strings.LastIndexByte(text[:cmdStart], '\n') + 1
	indent := ""
	if strings.TrimSpace(text[lineStart:cmdStart]) == "" {
		indent = text[lineStart:cmdStart]
	}
	rewritten := text[:tok.start] + `"$GSA_EMAIL"` + text[tok.end:]
	return rewritten[:lineStart] + indent + "GSA_EMAIL=" + origRaw + "\n" + rewritten[lineStart:]
}

// injectGKEAccountDecoy locates the `gcloud iam service-accounts add-iam-policy-binding`
// logical command in text (skipping `gcloudBindingValueFlags` and `\` line
// continuations) and rewrites ONLY its exact positional GSA token into an
// `--account <orig>` decoy followed by a wrong target SA, leaving earlier
// `GSA_EMAIL="..."` assignments and surrounding shell quoting intact.
func injectGKEAccountDecoy(text string) string {
	_, tok, ddStart, found := findGKEBindingPositionalGSAToken(text)
	if !found {
		return text
	}
	origRaw := text[tok.start:tok.end]
	projExpr := "$BQ_PROJECT"
	if strings.Contains(origRaw, "${BQ_PROJECT}") || (!strings.Contains(origRaw, "$BQ_PROJECT") && strings.Contains(text, "${BQ_PROJECT}")) {
		projExpr = "${BQ_PROJECT}"
	}
	wrongToken := `"wrong-sa@` + projExpr + `.iam.gserviceaccount.com"`
	if ddStart >= 0 {
		return text[:ddStart] + "--account " + origRaw + " " + text[ddStart:tok.start] + wrongToken + text[tok.end:]
	}
	return text[:tok.start] + "--account " + origRaw + " " + wrongToken + text[tok.end:]
}

func TestQuickstartGKEBindingExecutes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("GKE binding shell execution test skipped on windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}
	in := loadQuickstartInputs(t)
	doc := docsNormalizeEOL(testsupport.ReadRepoText(t, quickstartRelPath))
	wantSAID, tfProbs := extractTerraformServiceAccountID(doc, in.repoRoot, in.tfDefaultServiceAccountID)
	if len(tfProbs) != 0 {
		t.Fatalf("extractTerraformServiceAccountID failed on checked-in doc: %v", tfProbs)
	}
	helmReleaseName, helmNamespace, helmSAName, helmProbs := extractHelmInstallTarget(doc, in.repoRoot, in.tfDefaultServiceAccountID)
	if len(helmProbs) != 0 {
		t.Fatalf("extractHelmInstallTarget failed on checked-in doc: %v", helmProbs)
	}
	var gkeBlock *fencedBlock
	for _, b := range extractFencedBlocks(doc) {
		if (b.lang == "bash" || b.lang == "sh") && strings.Contains(b.body, "gcloud iam service-accounts add-iam-policy-binding") {
			cp := b
			gkeBlock = &cp
			break
		}
	}
	if gkeBlock == nil {
		t.Fatal("GKE Workload Identity binding block not found in docs/quickstart.md")
	}
	if probs := validateGKEBindingFence(t, *gkeBlock, wantSAID, helmReleaseName, helmNamespace, helmSAName, in.helmKSASuffix); len(probs) != 0 {
		t.Fatalf("validateGKEBindingFence rejected checked-in block: %v", probs)
	}
	t.Run("account_flag_decoy_fails_live_execution", func(t *testing.T) {
		unbracedBody := gkeProjectPlainOrBracedRE.ReplaceAllLiteralString(
			bqProjectVarRE.ReplaceAllLiteralString(gkeBlock.body, "$BQ_PROJECT"),
			"$GKE_PROJECT",
		)
		bracedBody := gkeProjectPlainOrBracedRE.ReplaceAllLiteralString(
			bqProjectVarRE.ReplaceAllLiteralString(gkeBlock.body, "${BQ_PROJECT}"),
			"${GKE_PROJECT}",
		)
		if unbracedBody == bracedBody {
			t.Fatal("failed to construct distinct unbraced and braced GKE binding starting variants")
		}
		gsaVarBody := extractGKEBindingToGSAVar(unbracedBody)
		if gsaVarBody == unbracedBody {
			t.Fatal("failed to construct GSA_EMAIL variable starting variant")
		}
		unquotedLiteralBody := strings.Replace(
			unbracedBody,
			`"`+wantSAID+`@$BQ_PROJECT.iam.gserviceaccount.com"`,
			wantSAID+`@$BQ_PROJECT.iam.gserviceaccount.com`,
			1,
		)
		continuationBeforeGSABody := strings.Replace(
			unbracedBody,
			`gcloud iam service-accounts add-iam-policy-binding "`+wantSAID+`@$BQ_PROJECT.iam.gserviceaccount.com"`,
			"gcloud iam service-accounts add-iam-policy-binding \\\n  \""+wantSAID+`@$BQ_PROJECT.iam.gserviceaccount.com"`,
			1,
		)
		gsaVarMultilineBody := extractGKEBindingToGSAVar(continuationBeforeGSABody)
		if gsaVarMultilineBody == continuationBeforeGSABody {
			t.Fatal("failed to construct multi-line GSA_EMAIL variable starting variant")
		}
		flagsBeforeGSABody := "export GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"\n" +
			"gcloud iam service-accounts add-iam-policy-binding \\\n" +
			"  --role=roles/iam.workloadIdentityUser \\\n" +
			"  --member \"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\" \\\n" +
			"  \"" + wantSAID + "@$BQ_PROJECT.iam.gserviceaccount.com\"\n"
		bqSAVarBody := "export BQ_SA=\"" + wantSAID + "\"\n" +
			"export GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"\n" +
			"gcloud iam service-accounts add-iam-policy-binding \"$BQ_SA@$BQ_PROJECT.iam.gserviceaccount.com\" \\\n" +
			"  --role=roles/iam.workloadIdentityUser \\\n" +
			"  --member=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"\n"
		for _, tc := range []struct {
			name         string
			body         string
			wantProjExpr string
			wantSA       string
		}{
			{name: "unbraced_vars", body: unbracedBody, wantProjExpr: "$BQ_PROJECT", wantSA: wantSAID},
			{name: "braced_vars", body: bracedBody, wantProjExpr: "${BQ_PROJECT}", wantSA: wantSAID},
			{name: "gsa_email_in_var", body: gsaVarBody, wantProjExpr: "$BQ_PROJECT", wantSA: wantSAID},
			{name: "gsa_email_in_var_multiline_continuation", body: gsaVarMultilineBody, wantProjExpr: "$BQ_PROJECT", wantSA: wantSAID},
			{name: "unquoted_literal", body: unquotedLiteralBody, wantProjExpr: "$BQ_PROJECT", wantSA: wantSAID},
			{name: "backslash_continuation_before_gsa", body: continuationBeforeGSABody, wantProjExpr: "$BQ_PROJECT", wantSA: wantSAID},
			{name: "flags_before_positional_gsa", body: flagsBeforeGSABody, wantProjExpr: "$BQ_PROJECT", wantSA: wantSAID},
			{name: "bq_sa_var_in_email", body: bqSAVarBody, wantProjExpr: "$BQ_PROJECT", wantSA: wantSAID},
		} {
			t.Run(tc.name, func(t *testing.T) {
				startBlock := *gkeBlock
				startBlock.body = tc.body
				if probs := validateGKEBindingFence(t, startBlock, tc.wantSA, helmReleaseName, helmNamespace, helmSAName, in.helmKSASuffix); len(probs) != 0 {
					t.Fatalf("validateGKEBindingFence rejected valid starting form (%s): %v", tc.name, probs)
				}
				decoy := *gkeBlock
				decoy.body = injectGKEAccountDecoy(tc.body)
				if decoy.body == tc.body {
					t.Fatalf("decoy mutation did not change GKE block (%s)", tc.name)
				}
				if (tc.name == "gsa_email_in_var" || tc.name == "gsa_email_in_var_multiline_continuation") && !strings.Contains(decoy.body, `GSA_EMAIL="`+wantSAID+`@$BQ_PROJECT.iam.gserviceaccount.com"`) {
					t.Fatalf("injectGKEAccountDecoy corrupted GSA_EMAIL assignment:\n%s", decoy.body)
				}
				wantWrong := `"wrong-sa@` + tc.wantProjExpr + `.iam.gserviceaccount.com"`
				if !strings.Contains(decoy.body, wantWrong) {
					t.Fatalf("decoy mutation corrupted project variable spelling (%s): missing %s in:\n%s", tc.name, wantWrong, decoy.body)
				}
				// Assert the static parser rejects the decoy directly.
				blockEnv := guideShellEnv{}
				applyShellEnvStatements(decoy.body, &blockEnv, true)
				var bindingCmd string
				for _, cmd := range logicalShellCommands(decoy.body) {
					if strings.HasPrefix(cmd, "gcloud iam service-accounts add-iam-policy-binding ") {
						bindingCmd = cmd
						break
					}
				}
				staticProbs := validateGKEBindingStaticCmdWithEnv(bindingCmd, tc.wantSA, helmReleaseName, helmNamespace, helmSAName, in.helmKSASuffix, blockEnv)
				if !slices.ContainsFunc(staticProbs, func(p string) bool { return strings.Contains(p, "must target exact GCP service account") }) {
					t.Fatalf("static check did not reject --account decoy (%s): %v", tc.name, staticProbs)
				}
				// Assert the live execution path also rejects the decoy directly (and does NOT fail with exit 127).
				calls, err := runGKEBindingFence(t, decoy.lang, decoy.body, []string{
					"BQ_PROJECT=bq-dataset-proj-228",
					"GKE_PROJECT=gke-cluster-proj-228",
				})
				if err != nil {
					t.Fatalf("runGKEBindingFence unexpectedly failed on decoy (%s): %v", tc.name, err)
				}
				liveProbs := validateSingleGKEBindingInvocation(calls, tc.wantSA, "bq-dataset-proj-228", "gke-cluster-proj-228", helmReleaseName, helmNamespace, helmSAName, in.helmKSASuffix)
				if !slices.ContainsFunc(liveProbs, func(p string) bool { return strings.Contains(p, "must target exact GCP service account") }) {
					t.Fatalf("live execution check did not reject --account decoy (%s): %v", tc.name, liveProbs)
				}
			})
		}
	})
	t.Run("hermetic_path_blocks_external_host_binaries", func(t *testing.T) {
		if _, err := runGKEBindingFence(t, "bash", "uname -s\n"+gkeBlock.body, []string{"BQ_PROJECT=proj-a", "GKE_PROJECT=proj-b"}); err == nil {
			t.Fatal("expected runGKEBindingFence with empty PATH to fail on unstubbed external command uname")
		}
		// Even when caller envVars includes PATH=/usr/bin:/bin (e.g. from a guide
		// setting PATH), the runner-owned hermetic PATH must stay protected.
		if _, err := runGKEBindingFence(t, "bash", "uname -s\n"+gkeBlock.body, []string{"PATH=/usr/bin:/bin", "BQ_PROJECT=proj-a", "GKE_PROJECT=proj-b"}); err == nil {
			t.Fatal("expected runGKEBindingFence to ignore caller PATH=/usr/bin:/bin and still block uname")
		}
		guideWithPATH := guideShellEnv{
			vars: map[string]string{"PATH": "/usr/bin:/bin", "HOME": "/tmp/evil-home", "GKE_REC_DIR": "/tmp/evil-rec"},
		}
		if probs := validateGKEBindingFenceWithEnv(t, *gkeBlock, wantSAID, helmReleaseName, helmNamespace, helmSAName, in.helmKSASuffix, guideWithPATH); len(probs) != 0 {
			t.Fatalf("validateGKEBindingFenceWithEnv failed when guide set PATH/HOME/GKE_REC_DIR: %v", probs)
		}
		// Map-only guideShellEnv{vars: ...} (without ops) with dependent variables
		// must expand deterministically across repeated runs regardless of map iteration order.
		gsaFromMapBlock := *gkeBlock
		gsaFromMapBlock.body = strings.Replace(
			gsaFromMapBlock.body,
			`"`+wantSAID+`@$BQ_PROJECT.iam.gserviceaccount.com"`,
			`"$GSA_EMAIL"`,
			1,
		)
		depMapEnv := guideShellEnv{
			vars: map[string]string{
				"GSA_EMAIL": "$SA_ID@$BQ_PROJECT.iam.gserviceaccount.com",
				"SA_ID":     wantSAID,
			},
		}
		for iter := 0; iter < 5; iter++ {
			if probs := validateGKEBindingFenceWithEnv(t, gsaFromMapBlock, wantSAID, helmReleaseName, helmNamespace, helmSAName, in.helmKSASuffix, depMapEnv); len(probs) != 0 {
				t.Fatalf("deterministic map-only dependent env replay failed on iter %d: %v", iter, probs)
			}
		}
		// Inline `export PATH="/usr/bin:/bin"` or `GKE_REC_DIR=...` inside the GKE
		// binding fence itself must fail closed under `readonly PATH HOME GKE_REC_DIR`
		// in both `bash` and `sh` so host binaries can never be unmasked.
		for _, lang := range []string{"bash", "sh"} {
			if _, err := runGKEBindingFence(t, lang, "export PATH=\"/usr/bin:/bin\"\nuname -s\n"+gkeBlock.body, []string{"BQ_PROJECT=proj-a", "GKE_PROJECT=proj-b"}); err == nil {
				t.Fatalf("expected runGKEBindingFence(%s) to fail closed on inline export PATH + uname -s", lang)
			}
			if _, err := runGKEBindingFence(t, lang, "GKE_REC_DIR=\"/tmp\"\n"+gkeBlock.body, []string{"BQ_PROJECT=proj-a", "GKE_PROJECT=proj-b"}); err == nil {
				t.Fatalf("expected runGKEBindingFence(%s) to fail closed on inline GKE_REC_DIR override", lang)
			}
		}
	})
}

// TestQuickstartGKEBindingFenceRunnerReportsHarnessFailures pins how the GKE
// binding fence runner reports failures: an ordinary non-zero exit comes back
// as an error naming the exit status once, while a background process holding
// the output pipes past WaitDelay fails the calling test through
// validateGKEBindingFenceWithEnv instead of surfacing as an ordinary problem
// that a negative check could mistake for a fail-closed rejection.
func TestQuickstartGKEBindingFenceRunnerReportsHarnessFailures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("GKE binding shell execution test skipped on windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}

	t.Run("non_zero_exit_names_status_once", func(t *testing.T) {
		_, err := runGKEBindingFence(t, "bash", "exit 7\n", nil)
		if err == nil {
			t.Fatal("expected a fence exiting 7 to fail")
		}
		if n := strings.Count(err.Error(), "exit status 7"); n != 1 {
			t.Fatalf("error names exit status 7 %d times, want exactly once: %v", n, err)
		}
	})

	t.Run("pipe_holder_fails_the_calling_test", func(t *testing.T) {
		sleepBin, err := exec.LookPath("sleep")
		if err != nil {
			t.Skip("sleep not found in PATH")
		}
		// The runner empties PATH, so the background holder needs an absolute path.
		quotedSleep := "'" + strings.ReplaceAll(sleepBin, "'", `'\''`) + "'"
		holder := fencedBlock{lang: "bash", body: quotedSleep + " 3 &\n"}
		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			_ = validateGKEBindingFenceWithEnv(tb, holder, "sa-id", "release", "ns", "ksa", "", guideShellEnv{})
		})
		if !fatalled || !strings.Contains(msg, "exec.ErrWaitDelay") {
			t.Fatalf("fatalled=%v msg=%q, want Fatalf naming exec.ErrWaitDelay", fatalled, msg)
		}
	})
}

func TestQuickstartSmokeBlockExecutesInBothModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash smoke execution test skipped on windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found in PATH")
	}

	doc := docsNormalizeEOL(testsupport.ReadRepoText(t, quickstartRelPath))
	var smokeBlock fencedBlock
	for _, b := range extractFencedBlocks(doc) {
		if (b.lang == "bash" || b.lang == "sh") && strings.Contains(b.body, "curl ") && strings.Contains(b.body, "bq query ") {
			smokeBlock = b
			break
		}
	}
	if smokeBlock.body == "" {
		t.Fatal("smoke bash block not found in docs/quickstart.md")
	}
	smokeLang := smokeBlock.lang
	smokeScript := smokeBlock.body

	extractSpanIDs := func(t *testing.T, body string) (traceID, spanID string) {
		t.Helper()
		var payload struct {
			ResourceSpans []struct {
				ScopeSpans []struct {
					Spans []struct {
						TraceID string `json:"traceId"`
						SpanID  string `json:"spanId"`
					} `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatalf("invalid span JSON %q: %v", body, err)
		}
		if len(payload.ResourceSpans) == 0 || len(payload.ResourceSpans[0].ScopeSpans) == 0 || len(payload.ResourceSpans[0].ScopeSpans[0].Spans) == 0 {
			t.Fatalf("span JSON %q missing resourceSpans[0].scopeSpans[0].spans[0]", body)
		}
		sp := payload.ResourceSpans[0].ScopeSpans[0].Spans[0]
		if len(sp.TraceID) != 32 || !hexIDRE.MatchString(sp.TraceID) {
			t.Fatalf("unexpected span traceId %q", sp.TraceID)
		}
		if len(sp.SpanID) != 16 || !hexIDRE.MatchString(sp.SpanID) {
			t.Fatalf("unexpected span spanId %q", sp.SpanID)
		}
		return sp.TraceID, sp.SpanID
	}

	extractLogIDs := func(t *testing.T, body string) (traceID, spanID string) {
		t.Helper()
		var payload struct {
			ResourceLogs []struct {
				ScopeLogs []struct {
					LogRecords []struct {
						TraceID string `json:"traceId"`
						SpanID  string `json:"spanId"`
					} `json:"logRecords"`
				} `json:"scopeLogs"`
			} `json:"resourceLogs"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatalf("invalid log JSON %q: %v", body, err)
		}
		if len(payload.ResourceLogs) == 0 || len(payload.ResourceLogs[0].ScopeLogs) == 0 || len(payload.ResourceLogs[0].ScopeLogs[0].LogRecords) == 0 {
			t.Fatalf("log JSON %q missing resourceLogs[0].scopeLogs[0].logRecords[0]", body)
		}
		lr := payload.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
		if len(lr.TraceID) != 32 || !hexIDRE.MatchString(lr.TraceID) {
			t.Fatalf("unexpected log traceId %q", lr.TraceID)
		}
		if len(lr.SpanID) != 16 || !hexIDRE.MatchString(lr.SpanID) {
			t.Fatalf("unexpected log spanId %q", lr.SpanID)
		}
		return lr.TraceID, lr.SpanID
	}

	assertDataBinaryStdin := func(t *testing.T, args []string) {
		t.Helper()
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "--data-binary" && args[i+1] == "@-" {
				return
			}
		}
		t.Errorf("curl args %q missing --data-binary @-", args)
	}

	t.Run("localhost_default_mode", func(t *testing.T) {
		// Prove hermetic env isolation: even if parent has OTLP_HTTP_URL set,
		// localhost mode ignores it and targets http://localhost:4318.
		t.Setenv("OTLP_HTTP_URL", "https://poison.example")
		curls, bqs := runQuickstartSmokeScript(t, smokeLang, smokeScript, nil)
		if len(curls) != 2 {
			t.Fatalf("got %d curl calls, want 2", len(curls))
		}
		if len(bqs) != 2 {
			t.Fatalf("got %d bq calls, want 2", len(bqs))
		}
		for idx, c := range curls {
			assertDataBinaryStdin(t, c.args)
			for _, a := range c.args {
				if a == "" {
					t.Errorf("curl call #%d received unexpected empty argv element: %q", idx+1, c.args)
				}
				if strings.HasPrefix(a, "Authorization:") {
					t.Errorf("localhost curl call #%d unexpectedly sent Authorization header: %q", idx+1, c.args)
				}
			}
		}
		if got := curls[0].args[len(curls[0].args)-1]; got != "http://localhost:4318/v1/traces" {
			t.Errorf("curl #1 URL = %q, want http://localhost:4318/v1/traces", got)
		}
		if got := curls[1].args[len(curls[1].args)-1]; got != "http://localhost:4318/v1/logs" {
			t.Errorf("curl #2 URL = %q, want http://localhost:4318/v1/logs", got)
		}
		spanTraceID, spanID := extractSpanIDs(t, curls[0].body)
		logTraceID, logSpanID := extractLogIDs(t, curls[1].body)
		if spanTraceID == logTraceID || spanID == logSpanID {
			t.Fatalf("expected distinct span (%s/%s) and log (%s/%s) IDs", spanTraceID, spanID, logTraceID, logSpanID)
		}
		if !bqArgsHaveStringParam(bqs[0].args, "trace_id", spanTraceID) || !bqArgsHaveStringParam(bqs[0].args, "span_id", spanID) {
			t.Errorf("bq #1 args %q missing span trace_id/span_id parameters", bqs[0].args)
		}
		if !bqArgsHaveStringParam(bqs[1].args, "trace_id", logTraceID) || !bqArgsHaveStringParam(bqs[1].args, "span_id", logSpanID) {
			t.Errorf("bq #2 args %q missing log trace_id/span_id parameters", bqs[1].args)
		}
	})

	t.Run("explicit_string_type_parameters", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "equals_form",
				script: toggleBQParamStringType(smokeScript),
			},
			{
				name:   "space_separated_form",
				script: toggleBQParamStringType(strings.ReplaceAll(smokeScript, `--parameter="`, `--parameter "`)),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.script == smokeScript {
					t.Fatalf("explicit_string_type_parameters/%s did not mutate smoke script", tc.name)
				}
				curls, bqs := runQuickstartSmokeScript(t, smokeLang, tc.script, nil)
				if len(curls) != 2 || len(bqs) != 2 {
					t.Fatalf("got %d curls and %d bqs, want 2 each", len(curls), len(bqs))
				}
				spanTraceID, spanID := extractSpanIDs(t, curls[0].body)
				logTraceID, logSpanID := extractLogIDs(t, curls[1].body)
				if !bqArgsHaveStringParam(bqs[0].args, "trace_id", spanTraceID) || !bqArgsHaveStringParam(bqs[0].args, "span_id", spanID) {
					t.Errorf("bq #1 args %q rejected explicit STRING parameters", bqs[0].args)
				}
				if !bqArgsHaveStringParam(bqs[1].args, "trace_id", logTraceID) || !bqArgsHaveStringParam(bqs[1].args, "span_id", logSpanID) {
					t.Errorf("bq #2 args %q rejected explicit STRING parameters", bqs[1].args)
				}
				// Negative control: mismatched ID or non-STRING type must fail.
				if bqArgsHaveStringParam(bqs[0].args, "span_id", logSpanID) {
					t.Errorf("bqArgsHaveStringParam unexpectedly accepted mismatched span_id")
				}
				if bqArgsHaveStringParam([]string{"--parameter=span_id:INT64:" + spanID}, "span_id", spanID) {
					t.Errorf("bqArgsHaveStringParam unexpectedly accepted INT64 type for span_id")
				}
			})
		}
	})

	t.Run("sh_fenced_smoke_block_rejected", func(t *testing.T) {
		shBlock := smokeBlock
		shBlock.lang = "sh"
		probs := validateSmokeSection(shBlock)
		if !slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, "must be fenced as bash") }) {
			t.Fatalf("expected validateSmokeSection to reject sh-fenced Bash smoke block, got %v", probs)
		}
		// When /bin/sh is a strict POSIX shell (e.g. dash on Linux), running
		// the array-using smoke script under sh also fails at execution time.
		if _, err := exec.LookPath("sh"); err == nil {
			probeCtx, probeCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer probeCancel()
			probeOut, probeErr := newBoundedCommand(probeCtx, "sh", "-c", "a=()").CombinedOutput()
			failIfBoundedCommandTimedOut(probeCtx, t, "POSIX sh array probe", probeErr, probeOut)
			var probeExit *exec.ExitError
			switch {
			case errors.As(probeErr, &probeExit) && probeExit.ExitCode() > 0:
				_, _, out, runErr := runQuickstartSmokeScriptRaw(t, "sh", smokeScript, nil)
				if runErr == nil {
					t.Fatal("expected sh-fenced smoke script using Bash arrays to fail under POSIX sh")
				}
				var runExit *exec.ExitError
				if !errors.As(runErr, &runExit) || runExit.ExitCode() <= 0 {
					t.Fatalf("sh-fenced smoke script did not exit non-zero under POSIX sh: %v\noutput:\n%s", runErr, out)
				}
			case probeErr != nil:
				t.Fatalf("POSIX sh array probe did not run: %v\noutput:\n%s", probeErr, probeOut)
			}
		}
	})

	t.Run("authenticated_cloud_run_mode", func(t *testing.T) {
		authScript := strings.Replace(smokeScript,
			`# AUTH_ARGS=(-H "Authorization: Bearer $(gcloud auth print-identity-token)")`,
			`AUTH_ARGS=(-H "Authorization: Bearer $(gcloud auth print-identity-token)")`, 1)
		if authScript == smokeScript {
			t.Fatal("failed to uncomment Cloud Run AUTH_ARGS line in smoke script")
		}
		const runURL = "https://bq-otel-collector-example.a.run.app"
		curls, bqs := runQuickstartSmokeScript(t, smokeLang, authScript, []string{"OTLP_HTTP_URL=" + runURL})
		if len(curls) != 2 || len(bqs) != 2 {
			t.Fatalf("got %d curls and %d bqs, want 2 each", len(curls), len(bqs))
		}
		if got := curls[0].args[len(curls[0].args)-1]; got != runURL+"/v1/traces" {
			t.Errorf("curl #1 URL = %q, want %s/v1/traces", got, runURL)
		}
		if got := curls[1].args[len(curls[1].args)-1]; got != runURL+"/v1/logs" {
			t.Errorf("curl #2 URL = %q, want %s/v1/logs", got, runURL)
		}
		for idx, c := range curls {
			assertDataBinaryStdin(t, c.args)
			assertValidAuthHeaderArgs(t, c.args, "Authorization: Bearer test-oidc-token")
			if slices.Contains(c.args, "Bearer") {
				t.Errorf("curl #%d split Bearer token across argv elements: %q", idx+1, c.args)
			}
		}

		// Negative control: dropping inner quotes splits the Authorization header across argv.
		brokenAuthScript := strings.ReplaceAll(authScript, `${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}`, `${AUTH_ARGS[@]+${AUTH_ARGS[@]}}`)
		if brokenAuthScript == authScript {
			t.Fatal("negative control failed to mutate AUTH_ARGS expansion")
		}
		brokenCurls, _ := runQuickstartSmokeScript(t, smokeLang, brokenAuthScript, []string{"OTLP_HTTP_URL=" + runURL})
		if len(brokenCurls) != 2 || !slices.Contains(brokenCurls[0].args, "Bearer") {
			t.Fatalf("negative control expected unquoted AUTH_ARGS to split Bearer arg, got %q", brokenCurls)
		}
	})
}

func TestQuickstartMatchesRepoContract(t *testing.T) {
	in := loadQuickstartInputs(t)
	doc := testsupport.ReadRepoText(t, quickstartRelPath)
	for _, p := range quickstartProblems(t, doc, in) {
		t.Error(p)
	}
	t.Run("CRLF line endings pass quickstart checks", func(t *testing.T) {
		crlf := strings.ReplaceAll(docsNormalizeEOL(doc), "\n", "\r\n")
		for _, p := range quickstartProblems(t, crlf, in) {
			t.Errorf("quickstartProblems with CRLF: %s", p)
		}
	})
}

func verifyQuickstartMutations(t *testing.T, base string, in quickstartInputs) {
	t.Helper()
	wantTag, err := expectedHelmImageTag(in.helmValues, in.helmChart)
	if err != nil {
		t.Fatalf("expectedHelmImageTag: %v", err)
	}
	staleTag := "0.1.0"
	if staleTag == wantTag {
		staleTag = "0.0.9"
	}
	imgRef := "ghcr.io/googlecloudplatform/bq-otel-collector:" + wantTag
	wantSAID, _ := extractTerraformServiceAccountID(base, in.repoRoot, in.tfDefaultServiceAccountID)

	// Baseline itself must have zero problems.
	for _, p := range quickstartProblems(t, base, in) {
		t.Errorf("valid doc rejected: %s", p)
	}

	cases := []struct {
		name     string
		mutate   func(string) string
		inMod    func(quickstartInputs) quickstartInputs
		wantSubs string
	}{
		{
			name: "broken_relative_link",
			mutate: func(s string) string {
				return strings.Replace(s, "../SUPPORT.md", "../NO_SUCH_FILE.md", 1)
			},
			wantSubs: "broken relative link",
		},
		{
			name: "broken_markdown_anchor",
			mutate: func(s string) string {
				return strings.Replace(s, "(deployment-models.md#workload-identity-federation-gke)", "(deployment-models.md#no-such-anchor)", 1)
			},
			wantSubs: "broken anchor",
		},
		{
			name: "one_stale_image_tag_in_note",
			mutate: func(s string) string {
				return strings.Replace(s, imgRef, "ghcr.io/googlecloudplatform/bq-otel-collector:"+staleTag, 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, staleTag, wantTag),
		},
		{
			name: "inline_code_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "`"+imgRef+"`", "`"+imgRef+".`", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+".", wantTag),
		},
		{
			name: "inline_code_command_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "`"+imgRef+"`", "`docker pull "+imgRef+".`", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+".", wantTag),
		},
		{
			name: "inline_code_image_tag_trailing_comma",
			mutate: func(s string) string {
				return strings.Replace(s, "`"+imgRef+"`", "`gcrane cp "+imgRef+", us-docker.pkg.dev/my-project/otel/bq-otel-collector:"+wantTag+"`", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+",", wantTag),
		},
		{
			name: "fenced_code_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "terraform -chdir=deploy/terraform init", "docker pull "+imgRef+".\nterraform -chdir=deploy/terraform init", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+".", wantTag),
		},
		{
			name: "blockquote_fenced_image_tag_trailing_dot",
			mutate: func(s string) string {
				return strings.Replace(s, "> [!NOTE]\n", "> [!NOTE]\n> ```bash\n> docker pull "+imgRef+".\n> ```\n", 1)
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, wantTag+".", wantTag),
		},
		{
			name: "empty_helm_image_tag_falls_back_to_app_version_and_rejects_mismatch",
			mutate: func(s string) string {
				return strings.Replace(s, imgRef, "ghcr.io/googlecloudplatform/bq-otel-collector:"+staleTag, 1)
			},
			inMod: func(orig quickstartInputs) quickstartInputs {
				cp := orig
				cp.helmValues = map[string]any{
					"image":    map[string]any{"tag": ""},
					"bigquery": orig.helmValues["bigquery"],
				}
				return cp
			},
			wantSubs: fmt.Sprintf(`has tag %q, want %q`, staleTag, wantTag),
		},
		{
			name: "stray_cd_deploy_terraform",
			mutate: func(s string) string {
				return strings.Replace(s, "terraform -chdir=deploy/terraform init", "cd deploy/terraform\nterraform init", 1)
			},
			wantSubs: "cd deploy/terraform",
		},
		{
			name: "track_b_missing_auto_create_disable",
			mutate: func(s string) string {
				return trackBAutoCreateRE.ReplaceAllString(s, "")
			},
			wantSubs: "inherits auto_create",
		},
		{
			name: "track_b_unknown_exporter_key",
			mutate: func(s string) string {
				return strings.Replace(s, "stream_pool_size: 8", "stream_pool_count: 8", 1)
			},
			wantSubs: "Track B YAML snippet",
		},
		{
			name: "unknown_validate_flag",
			mutate: func(s string) string {
				return strings.Replace(s, `-dataset="$BQ_DATASET"`, `-dataset="$BQ_DATASET" -bogus-flag=true`, 1)
			},
			wantSubs: "unknown flag -bogus-flag for cmd/bq-otel-validate",
		},
		{
			name: "unknown_validate_flag_multiline_continuation",
			mutate: func(s string) string {
				return strings.Replace(s, `-dataset="$BQ_DATASET"`, "-dataset=\"$BQ_DATASET\" \\\n  -bogus-cont-flag=true", 1)
			},
			wantSubs: "unknown flag -bogus-cont-flag for cmd/bq-otel-validate",
		},
		{
			name: "unknown_validate_comment_flag",
			mutate: func(s string) string {
				return strings.Replace(s, "-quarantine=false", "-bogus-comment-flag=false", 1)
			},
			wantSubs: "unknown flag -bogus-comment-flag in cmd/bq-otel-validate comment",
		},
		{
			name: "invalid_validate_checks_value",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "-checks=schema,iam,storage-write", "-checks=schema,unknown-check")
			},
			wantSubs: "invalid bq-otel-validate -checks=schema,unknown-check",
		},
		{
			name: "unknown_testbench_flag",
			mutate: func(s string) string {
				return strings.Replace(s, "-duration=60s", "-duration=60s -bad-bench-flag=1", 1)
			},
			wantSubs: "unknown flag -bad-bench-flag for cmd/bq-otel-testbench",
		},
		{
			name: "unknown_quarantine_replay_flag",
			mutate: func(s string) string {
				return strings.Replace(s, "-dry-run", "-dry-run -bad-replay-flag", 1)
			},
			wantSubs: "unknown flag -bad-replay-flag for cmd/bq-quarantine-replay",
		},
		{
			name: "unknown_terraform_variable_quoted",
			mutate: func(s string) string {
				return strings.Replace(s, `-var="offload_bucket=my-offload-bucket"`, `-var="nonexistent_tf_var=true"`, 1)
			},
			wantSubs: `unknown Terraform variable "nonexistent_tf_var"`,
		},
		{
			name: "unknown_terraform_variable_unquoted",
			mutate: func(s string) string {
				return strings.Replace(s, `-var="location=$BQ_LOCATION"`, `-var=nonexistent_unquoted=$BQ_LOCATION`, 1)
			},
			wantSubs: `unknown Terraform variable "nonexistent_unquoted"`,
		},
		{
			name: "unknown_terraform_variable_space_separated",
			mutate: func(s string) string {
				return strings.Replace(s, `-var="location=$BQ_LOCATION"`, `-var "nonexistent_spaced=$BQ_LOCATION"`, 1)
			},
			wantSubs: `unknown Terraform variable "nonexistent_spaced"`,
		},
		{
			name: "unknown_helm_value",
			mutate: func(s string) string {
				return strings.Replace(s, `--set bigquery.dataset="$BQ_DATASET"`, `--set bigquery.nonexistentKey="$BQ_DATASET"`, 1)
			},
			wantSubs: `unknown Helm value "bigquery.nonexistentKey"`,
		},
		{
			name: "missing_helm_location",
			mutate: func(s string) string {
				return strings.Replace(s, " \\\n    --set bigquery.location=\"$BQ_LOCATION\"", "", 1)
			},
			wantSubs: "Helm install command must pass --set bigquery.location",
		},
		{
			name: "missing_smoke_logs_query_only",
			mutate: func(s string) string {
				return smokeLogQueryBlockRE.ReplaceAllString(s, "")
			},
			wantSubs: "smoke block has 0 bq query commands targeting otel_logs_dedup, want 1",
		},
		{
			name: "smoke_log_query_copies_spans_table",
			mutate: func(s string) string {
				return strings.Replace(s,
					"SELECT COUNT(*) AS logs FROM \\`$BQ_PROJECT.$BQ_DATASET.otel_logs_dedup\\`",
					"SELECT COUNT(*) AS logs FROM \\`$BQ_PROJECT.$BQ_DATASET.otel_spans_dedup\\`", 1)
			},
			wantSubs: "smoke block has 0 bq query commands targeting otel_logs_dedup, want 1",
		},
		{
			name: "smoke_one_curl_hardcodes_localhost",
			mutate: func(s string) string {
				return smokeLogURLRE.ReplaceAllString(s, "http://localhost:4318/v1/logs")
			},
			wantSubs: "smoke curl command 2 must target $OTLP_HTTP_URL",
		},
		{
			name: "smoke_reuses_same_trace_id_for_span_and_log",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "$LOG_TRACE_ID", "$SPAN_TRACE_ID")
			},
			wantSubs: "reuse the same traceId variable",
		},
		{
			name: "smoke_log_payload_missing_span_id",
			mutate: func(s string) string {
				return strings.Replace(s, `,"spanId":"$LOG_SPAN_ID"`, "", 1)
			},
			wantSubs: "smoke /v1/logs payload missing shell variable for spanId",
		},
		{
			name: "smoke_missing_span_partition_filter",
			mutate: func(s string) string {
				return strings.Replace(s, "start_time BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND TIMESTAMP_ADD(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND ", "", 1)
			},
			wantSubs: "smoke otel_spans_dedup query must include a start_time partition filter",
		},
		{
			name: "smoke_missing_log_partition_filter",
			mutate: func(s string) string {
				return strings.Replace(s, "timestamp BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND TIMESTAMP_ADD(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND ", "", 1)
			},
			wantSubs: "smoke otel_logs_dedup query must include a timestamp partition filter",
		},
		{
			name: "smoke_missing_cloud_run_proxy",
			mutate: func(s string) string {
				return gcloudRunProxyCmdRE.ReplaceAllString(s, "gcloud run services describe bq-otel-collector")
			},
			wantSubs: "smoke section missing gcloud run services proxy --port=4318",
		},
		{
			name: "smoke_missing_cloud_run_proxy_viewer_iam",
			mutate: func(s string) string {
				s = strings.ReplaceAll(s, "run.services.get", "run.routes.invoke")
				s = strings.ReplaceAll(s, "roles/run.viewer", "roles/run.invoker")
				return s
			},
			wantSubs: "run.services.get",
		},
		{
			name: "smoke_log_curl_missing_data_binary",
			mutate: func(s string) string {
				return smokeLogDataBinaryRE.ReplaceAllString(s, "$1")
			},
			wantSubs: "smoke curl command 2 must pass --data-binary @-",
		},
		{
			name: "smoke_unquoted_inner_auth_args",
			mutate: func(s string) string {
				return strings.Replace(s, `${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}`, `${AUTH_ARGS[@]+${AUTH_ARGS[@]}}`, 1)
			},
			wantSubs: "must pass double-quoted guarded",
		},
		{
			name: "smoke_log_query_mismatched_span_id",
			mutate: func(s string) string {
				return bqLogSpanIDParamRE.ReplaceAllLiteralString(s, `--parameter="span_id::$SPAN_ID"`)
			},
			wantSubs: "smoke /v1/logs uses $LOG_SPAN_ID but otel_logs_dedup queries span_id $SPAN_ID",
		},
		{
			name: "smoke_span_query_wrong_parameter_type",
			mutate: func(s string) string {
				return regexp.MustCompile(`--parameter(?:=|\s+)"?span_id:(?:(?i:STRING))?:\$\{?SPAN_ID\}?"?`).ReplaceAllLiteralString(s, `--parameter="span_id:INT64:$SPAN_ID"`)
			},
			wantSubs: "smoke otel_spans_dedup bq query must pass a default or STRING --parameter for span_id",
		},
		{
			name: "smoke_log_query_missing_span_id_parameter",
			mutate: func(s string) string {
				return bqLogSpanIDParamRE.ReplaceAllLiteralString(s, "")
			},
			wantSubs: "smoke otel_logs_dedup bq query must pass a default or STRING --parameter for span_id",
		},
		{
			name: "smoke_quoted_heredoc_disables_expansion",
			mutate: func(s string) string {
				return smokeLogHeredocRE.ReplaceAllString(s, "$1 <<'EOF'")
			},
			wantSubs: "uses a quoted heredoc delimiter",
		},
		{
			name: "smoke_observed_timestamp_does_not_satisfy_partition_filter",
			mutate: func(s string) string {
				return strings.Replace(s, "WHERE timestamp BETWEEN", "WHERE observed_timestamp BETWEEN", 1)
			},
			wantSubs: "smoke otel_logs_dedup query must include a timestamp partition filter",
		},
		{
			name: "smoke_sql_missing_trace_id_predicate",
			mutate: func(s string) string {
				return strings.Replace(s, "INTERVAL 1 HOUR) AND trace_id=@trace_id AND span_id=@span_id\"\n```", "INTERVAL 1 HOUR) AND span_id=@span_id\"\n```", 1)
			},
			wantSubs: "smoke otel_logs_dedup SQL must filter on trace_id=@trace_id and span_id=@span_id",
		},
		{
			name: "smoke_log_trace_id_aliased_to_span_trace_id",
			mutate: func(s string) string {
				return strings.Replace(s, "LOG_TRACE_ID=$(openssl rand -hex 16)", "LOG_TRACE_ID=$SPAN_TRACE_ID", 1)
			},
			wantSubs: "must each be independently generated",
		},
		{
			name: "smoke_invalid_json_heredoc",
			mutate: func(s string) string {
				return strings.Replace(s, `"severityText":"INFO","body":{"stringValue":"smoke"}}]}]}]}`, `"severityText":"INFO","body":{"stringValue":"smoke"}}]}]}`, 1)
			},
			wantSubs: "heredoc body is not valid JSON",
		},
		{
			name: "smoke_missing_otlp_http_url_default",
			mutate: func(s string) string {
				return smokeOTLPDefaultLineRE.ReplaceAllString(s, "")
			},
			wantSubs: "smoke block must define default OTLP_HTTP_URL",
		},
		{
			name: "smoke_unguarded_auth_args_expansion",
			mutate: func(s string) string {
				return strings.Replace(s, `${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"}`, `"${AUTH_ARGS[@]}"`, 1)
			},
			wantSubs: "uses unguarded",
		},
		{
			name: "missing_gke_workload_identity_role_in_command",
			mutate: func(s string) string {
				return gkeRoleArgRE.ReplaceAllString(s, "--role=roles/viewer")
			},
			wantSubs: "GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser",
		},
		{
			name: "gke_binding_hardcodes_bq_project_pool",
			mutate: func(s string) string {
				return gkeProjectPoolRE.ReplaceAllLiteralString(s, "$BQ_PROJECT.svc.id.goog")
			},
			wantSubs: "must use a separate cluster-project variable (GKE_PROJECT)",
		},
		{
			name: "gke_binding_missing_gke_project_definition",
			mutate: func(s string) string {
				return gkeProjectAssignLineRE.ReplaceAllString(s, "")
			},
			wantSubs: "GKE Workload Identity binding block must define GKE_PROJECT",
		},
		{
			name: "gke_bullet_missing_deployment_models_link",
			mutate: func(s string) string {
				return strings.Replace(s, "(deployment-models.md#workload-identity-federation-gke)", "(../deploy/README.md#authentication)", 1)
			},
			wantSubs: "GKE Helm bullet must link to deployment-models.md#workload-identity-federation-gke",
		},
		{
			name: "gke_binding_missing_svc_id_goog_pool",
			mutate: func(s string) string {
				return strings.Replace(s, ".svc.id.goog[", ".iam.gserviceaccount.com[", 1)
			},
			wantSubs: "GKE Workload Identity binding command must target a .svc.id.goog[...] member",
		},
		{
			name: "gke_binding_broken_line_wrap_detaches_role",
			mutate: func(s string) string {
				re := regexp.MustCompile(`(gcloud\s+iam\s+service-accounts\s+add-iam-policy-binding\s+"?` + regexp.QuoteMeta(wantSAID) + `@\$\{?BQ_PROJECT\}?\.iam\.gserviceaccount\.com"?)[ \t]*\\`)
				return re.ReplaceAllString(s, "$1")
			},
			wantSubs: "GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser",
		},
		{
			name: "gke_binding_trailing_space_after_backslash",
			mutate: func(s string) string {
				re := regexp.MustCompile(`(gcloud\s+iam\s+service-accounts\s+add-iam-policy-binding\s+"?` + regexp.QuoteMeta(wantSAID) + `@\$\{?BQ_PROJECT\}?\.iam\.gserviceaccount\.com"?[ \t]*\\)\n`)
				return re.ReplaceAllString(s, "${1} \n")
			},
			wantSubs: "GKE Workload Identity binding command must pass --role=roles/iam.workloadIdentityUser",
		},
		{
			name: "gke_binding_wrong_ksa_default",
			mutate: func(s string) string {
				return gkeMemberKSARE.ReplaceAllStringFunc(s, func(match string) string {
					m := gkeMemberKSARE.FindStringSubmatch(match)
					if m == nil {
						return match
					}
					badKSA := "default"
					if m[2] == "default" {
						badKSA = "wrong-ksa"
					}
					return m[1] + badKSA + m[3]
				})
			},
			wantSubs: "GKE Workload Identity binding command",
		},
		{
			name: "gke_binding_second_invalid_member_flag",
			mutate: func(s string) string {
				return gkeMemberBracketRE.ReplaceAllString(s, `$0" --member="allUsers`)
			},
			wantSubs: "GKE Workload Identity binding command must target a .svc.id.goog[...] member",
		},
		{
			name: "gke_binding_wrong_gsa_name",
			mutate: func(s string) string {
				return strings.Replace(s, `"`+wantSAID+`@`, `"`+wantSAID+`-v1@`, 1)
			},
			wantSubs: "GKE Workload Identity binding command must target exact GCP service account",
		},
		{
			name: "gke_binding_prefixed_gsa_name",
			mutate: func(s string) string {
				return strings.Replace(s, `"`+wantSAID+`@`, `"not-`+wantSAID+`@`, 1)
			},
			wantSubs: "GKE Workload Identity binding command must target exact GCP service account",
		},
		{
			name:     "gke_binding_account_flag_decoy_wrong_sa",
			mutate:   injectGKEAccountDecoy,
			wantSubs: "GKE Workload Identity binding command must target exact GCP service account",
		},
		{
			name: "gke_binding_missing_service_account_member_prefix",
			mutate: func(s string) string {
				return strings.Replace(s, `--member="serviceAccount:`, `--member="`, 1)
			},
			wantSubs: "GKE Workload Identity binding command --member must start with serviceAccount:",
		},
		{
			name: "gke_binding_forces_gke_project_to_bq_project",
			mutate: func(s string) string {
				re := regexp.MustCompile(`export GKE_PROJECT="\$\{GKE_PROJECT:-\$\{?BQ_PROJECT\}?\}"`)
				return re.ReplaceAllLiteralString(s, `export GKE_PROJECT="$BQ_PROJECT"`)
			},
			wantSubs: "GKE_PROJECT",
		},
		{
			name: "smoke_block_fenced_as_sh",
			mutate: func(s string) string {
				return regexp.MustCompile("(?m)^```bash\\n((?:export )?OTLP_HTTP_URL=)").ReplaceAllString(s, "```sh\n$1")
			},
			wantSubs: "must be fenced as bash",
		},
		{
			name: "smoke_comment_tells_helm_to_skip_traces",
			mutate: func(s string) string {
				return strings.Replace(s, "# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):", "# Track A (skip on Helm Track B and standalone/Compose Track B):", 1)
			},
			wantSubs: "smoke block comments must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "smoke_comment_parenthetical_inherits_helm_skip",
			mutate: func(s string) string {
				return strings.Replace(s, "# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):", "# Track A & Helm Track B (skip /v1/traces):", 1)
			},
			wantSubs: "smoke block comments must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "smoke_comment_target_only_parenthetical_helm_skip",
			mutate: func(s string) string {
				return strings.Replace(s, "# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):", "# Skip the trace POST (Helm Track B only).", 1)
			},
			wantSubs: "smoke block comments must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "smoke_comment_helm_first_skip_traces",
			mutate: func(s string) string {
				return strings.Replace(s, "# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):", "# Helm Track B: skip the trace POST.", 1)
			},
			wantSubs: "smoke block comments must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "smoke_inline_heredoc_comment_tells_helm_to_skip_traces",
			mutate: func(s string) string {
				return strings.Replace(s, `"$OTLP_HTTP_URL/v1/traces" <<EOF`, `"$OTLP_HTTP_URL/v1/traces" <<EOF  # Skip the trace POST on Helm Track B.`, 1)
			},
			wantSubs: "smoke block comments must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "smoke_prose_helm_first_skip_traces",
			mutate: func(s string) string {
				return strings.Replace(s, "Standalone / Docker Compose Track B is logs-only — skip `/v1/traces` and the `otel_spans_dedup` query on that logs-only config.", "Standalone / Docker Compose Track B is logs-only — skip `/v1/traces` on that logs-only config. For Helm Track B, skip the trace POST.", 1)
			},
			wantSubs: "smoke prose must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "smoke_prose_helm_passive_skipped_traces",
			mutate: func(s string) string {
				return strings.Replace(s, "Standalone / Docker Compose Track B is logs-only — skip `/v1/traces` and the `otel_spans_dedup` query on that logs-only config.", "Standalone / Docker Compose Track B is logs-only — skip `/v1/traces` on that logs-only config. On Helm Track B, the trace POST should be skipped.", 1)
			},
			wantSubs: "smoke prose must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "smoke_prose_helm_cross_sentence_skip_traces",
			mutate: func(s string) string {
				return strings.Replace(s, "Standalone / Docker Compose Track B is logs-only — skip `/v1/traces` and the `otel_spans_dedup` query on that logs-only config.", "Standalone / Docker Compose Track B is logs-only — skip `/v1/traces` on that logs-only config. Helm Track B is logs-only. Skip the trace POST.", 1)
			},
			wantSubs: "smoke prose must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "track_b_drops_helm_three_pipelines_caveat",
			mutate: func(s string) string {
				return regexp.MustCompile(`Note that the Helm chart always renders [^\n]+?merged config\. `).ReplaceAllString(s, "")
			},
			wantSubs: "Track B prose must distinguish Helm",
		},
		{
			name: "track_b_helm_does_not_wire_all_three_pipelines",
			mutate: func(s string) string {
				return regexp.MustCompile(`Note that the Helm chart always renders [^\n]+?merged config\. `).ReplaceAllString(s, "Note that Helm does not wire all three pipelines — standalone / Docker Compose is logs-only. ")
			},
			wantSubs: "Track B prose must distinguish Helm",
		},
		{
			name: "track_b_helm_renders_logs_instead_of_traces_and_metrics",
			mutate: func(s string) string {
				return regexp.MustCompile(`Note that the Helm chart always renders [^\n]+?merged config\. `).ReplaceAllString(s, "Note that the Helm chart renders logs instead of traces and metrics — standalone / Docker Compose is logs-only. ")
			},
			wantSubs: "Track B prose must distinguish Helm",
		},
		{
			name: "track_b_helm_wires_traces_and_metrics_but_not_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`Note that the Helm chart always renders [^\n]+?merged config\. `).ReplaceAllString(s, "Note that Helm wires traces and metrics, but not logs — standalone / Docker Compose is logs-only. ")
			},
			wantSubs: "Track B prose must distinguish Helm",
		},
		{
			name: "track_b_prose_tells_helm_to_skip_traces",
			mutate: func(s string) string {
				return strings.Replace(s, "Note that `example/otel-collector-high-volume-logs.yaml` enables", "For Helm Track B, skip `/v1/traces`. Note that `example/otel-collector-high-volume-logs.yaml` enables", 1)
			},
			wantSubs: "Track B prose must not tell Helm users to skip /v1/traces or otel_spans_dedup",
		},
		{
			name: "track_b_drops_standalone_high_vol_example_ref",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "example/otel-collector-high-volume-logs.yaml", "example/otel-collector-config.yml")
			},
			wantSubs: "Track B prose must reference example/otel-collector-high-volume-logs.yaml",
		},
		{
			name: "validate_drops_helm_logs_only_distinction",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Track B (logs-only): add -signals=logs.\n")
			},
			wantSubs: "bq-otel-validate section must scope -signals=logs to standalone/Docker Compose logs-only",
		},
		{
			name: "validate_recommends_signals_logs_for_helm",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Helm Track B or Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_double_negative_forget_signals_logs_for_helm",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs. Do not forget to add -signals=logs for Helm (Helm always wires traces, logs, and metrics).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_wrapped_comment_recommends_signals_logs_for_helm",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# For Helm Track B or Standalone / Docker Compose Track B (logs-only)\n# add -signals=logs (Helm always wires traces, logs, and metrics).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_em_dash_recommends_signals_logs_for_helm",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only) or Helm Track B — add -signals=logs (Helm always wires traces, logs, and metrics).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_recommends_signals_logs_spaced_for_helm",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Helm Track B or Standalone / Docker Compose Track B (logs-only): add -signals logs (Helm always wires traces, logs, and metrics).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_helm_all_three_enabled_but_use_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs. On Helm, all three pipelines are enabled, but use -signals=logs for validation.\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_parenthetical_helm_all_three_enabled_but_use_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs (On Helm, all three pipelines are enabled, but use -signals=logs for validation).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_parenthetical_helm_wires_three_but_pass_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics, but pass -signals=logs on Helm).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_outer_helm_with_parenthetical_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics). For Helm Track B, run logs-only validation (`-signals=logs`).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_outer_helm_with_parenthetical_pass_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics). Use Helm Track B (pass -signals=logs).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_helm_semicolon_carry_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics). For Helm Track B, run logs-only validation; pass -signals=logs.\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_helm_cross_sentence_carry_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics). For Helm Track B, run logs-only validation. Pass -signals=logs.\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_parenthetical_also_use_this_flag_on_helm",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs (also use this flag on Helm, which wires traces, logs, and metrics).\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "validate_negates_signals_logs_for_standalone",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): do not pass -signals=logs (Helm always wires traces, logs, and metrics).\n")
			},
			wantSubs: "bq-otel-validate section must show -signals=logs for Track B / logs-only sandboxes",
		},
		{
			name: "validate_shared_cmd_both_helm_and_standalone_logs_only_intro",
			mutate: func(s string) string {
				s = strings.Replace(s, "Full view validation (and the `bq query` checks below)", "For both Helm and standalone logs-only deployments, full view validation (and the `bq query` checks below)", 1)
				return strings.Replace(s, "go run ./cmd/bq-otel-validate ", "go run ./cmd/bq-otel-validate -signals=logs ", 1)
			},
			wantSubs: "shared bq-otel-validate command must validate all three signals",
		},
		{
			name: "validate_shared_cmd_all_deployments_including_standalone_intro",
			mutate: func(s string) string {
				s = strings.Replace(s, "Full view validation (and the `bq query` checks below)", "For all deployments, including standalone logs-only deployments, full view validation (and the `bq query` checks below)", 1)
				return strings.Replace(s, "go run ./cmd/bq-otel-validate ", "go run ./cmd/bq-otel-validate -signals=logs ", 1)
			},
			wantSubs: "shared bq-otel-validate command must validate all three signals",
		},
		{
			name: "validate_shared_fence_only_standalone_if_deletes_three_signal_cmd",
			mutate: func(s string) string {
				return strings.Replace(
					s,
					"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"",
					"if [ \"$COLLECTOR_MODE\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nfi",
					1,
				)
			},
			wantSubs: "must include at least one non-standalone-gated three-signal bq-otel-validate command",
		},
		{
			name: "validate_anaphoric_cross_sentence_also_use_this_flag_on_helm",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^# Standalone / Docker Compose Track B[^\n]*\n`).ReplaceAllString(s, "# Standalone / Docker Compose Track B (logs-only): add -signals=logs (Helm always wires traces, logs, and metrics). Also use this flag on Helm.\n")
			},
			wantSubs: "bq-otel-validate section must not recommend -signals=logs for Helm",
		},
		{
			name: "quoted_image_tag_with_trailing_semicolon",
			mutate: func(s string) string {
				return strings.Replace(s, "`"+imgRef+"`", "`"+imgRef+";`", 1)
			},
			wantSubs: "container image reference",
		},
		{
			name: "validate_shared_cmd_passes_signals_logs_spaced",
			mutate: func(s string) string {
				return strings.Replace(s, "go run ./cmd/bq-otel-validate ", "go run ./cmd/bq-otel-validate -signals logs ", 1)
			},
			wantSubs: "shared bq-otel-validate command must validate all three signals",
		},
		{
			name: "validate_shared_cmd_passes_signals_logs_equals",
			mutate: func(s string) string {
				return strings.Replace(s, "go run ./cmd/bq-otel-validate ", "go run ./cmd/bq-otel-validate -signals=logs ", 1)
			},
			wantSubs: "shared bq-otel-validate command must validate all three signals",
		},
		{
			name: "validate_shared_cmd_rejects_mixed_case_signals",
			mutate: func(s string) string {
				return strings.Replace(s, "go run ./cmd/bq-otel-validate ", "go run ./cmd/bq-otel-validate -signals=Traces,Logs,Metrics ", 1)
			},
			wantSubs: "shared bq-otel-validate command has invalid -signals=",
		},
		{
			name: "smoke_drops_standalone_logs_only_scope",
			mutate: func(s string) string {
				return strings.Replace(s, "Standalone / Docker Compose Track B is logs-only", "Track B is logs-only", 1)
			},
			wantSubs: "smoke section must scope Track B logs-only skip guidance to the standalone/Docker Compose config",
		},
		{
			name: "missing_compose_foreground_note",
			mutate: func(s string) string {
				// Ensure the Compose command runs in the foreground even if the
				// baseline adopted `up -d`, then remove any foreground note line.
				s = setComposeUpDetachFlag(s, "")
				return composeForegroundLineRE.ReplaceAllString(s, "")
			},
			wantSubs: "Docker Compose bullet must note that compose up runs in the foreground",
		},
		{
			name: "missing_validate_signals_logs",
			mutate: func(s string) string {
				return regexp.MustCompile(`(?m)^#[^\n]*--?signals(?:=|\s+)(?:["']?)logs\b[^\n]*\n`).ReplaceAllString(s, "")
			},
			wantSubs: "bq-otel-validate section must show -signals=logs",
		},
		{
			name: "missing_offload_bucket_config_key",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "offload.bucket", "offload.target")
			},
			wantSubs: `missing expected exporter config key "offload.bucket"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(base)
			if mutated == base {
				t.Fatal("mutation did not change quickstart.md")
			}
			curIn := in
			if tc.inMod != nil {
				curIn = tc.inMod(in)
			}
			problems := quickstartProblems(t, mutated, curIn)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}

// swapOnce toggles between two equivalent substrings (a -> b if a is present,
// otherwise b -> a) so equivalence variants keep working regardless of which
// form the checked-in document currently uses.
func swapOnce(s, a, b string) string {
	if strings.Contains(s, a) {
		return strings.Replace(s, a, b, 1)
	}
	if strings.Contains(s, b) {
		return strings.Replace(s, b, a, 1)
	}
	return s
}

// stageTempQuickstartRepo builds a temporary repo root in t.TempDir() with
// symlinks to realRoot's docs, examples, dashboards, root Markdown files, and
// deploy subdirectories (keeping deploy/ and deploy/terraform/ as real temp
// directories so tests can drop custom values/tfvars files without mutating realRoot).
func stageTempQuickstartRepo(t *testing.T, realRoot string) string {
	t.Helper()
	tmpRoot := t.TempDir()
	for _, entry := range []string{"docs", "example", "dashboards", "README.md", "SUPPORT.md", "SECURITY.md"} {
		src := filepath.Join(realRoot, entry)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		if err := os.Symlink(src, filepath.Join(tmpRoot, entry)); err != nil {
			t.Fatalf("symlinking %s into temp repo: %v", entry, err)
		}
	}
	deployDir := filepath.Join(tmpRoot, "deploy")
	if err := os.MkdirAll(deployDir, 0o755); err != nil {
		t.Fatalf("creating temp deploy dir: %v", err)
	}
	deployEntries, err := os.ReadDir(filepath.Join(realRoot, "deploy"))
	if err != nil {
		t.Fatalf("reading deploy dir: %v", err)
	}
	for _, de := range deployEntries {
		if de.Name() == "terraform" {
			continue
		}
		if err := os.Symlink(filepath.Join(realRoot, "deploy", de.Name()), filepath.Join(deployDir, de.Name())); err != nil {
			t.Fatalf("symlinking deploy/%s: %v", de.Name(), err)
		}
	}
	tfDir := filepath.Join(deployDir, "terraform")
	if err := os.MkdirAll(tfDir, 0o755); err != nil {
		t.Fatalf("creating temp deploy/terraform dir: %v", err)
	}
	tfEntries, err := os.ReadDir(filepath.Join(realRoot, "deploy", "terraform"))
	if err != nil {
		t.Fatalf("reading deploy/terraform dir: %v", err)
	}
	for _, te := range tfEntries {
		if err := os.Symlink(filepath.Join(realRoot, "deploy", "terraform", te.Name()), filepath.Join(tfDir, te.Name())); err != nil {
			t.Fatalf("symlinking deploy/terraform/%s: %v", te.Name(), err)
		}
	}
	return tmpRoot
}

func TestQuickstartRejectsMutations(t *testing.T) {
	in := loadQuickstartInputs(t)
	base := docsNormalizeEOL(testsupport.ReadRepoText(t, quickstartRelPath))
	wantTag, err := expectedHelmImageTag(in.helmValues, in.helmChart)
	if err != nil {
		t.Fatalf("expectedHelmImageTag: %v", err)
	}
	bumpedTag := "0.3.0"
	if bumpedTag == wantTag {
		bumpedTag = "0.4.0"
	}
	imgRef := "ghcr.io/googlecloudplatform/bq-otel-collector:" + wantTag

	t.Run("real_repo_doc", func(t *testing.T) {
		verifyQuickstartMutations(t, base, in)
	})

	otlpPlainAssignRE := regexp.MustCompile(`(?m)^OTLP_HTTP_URL=`)
	otlpExportAssignRE := regexp.MustCompile(`(?m)^export OTLP_HTTP_URL=`)

	variants := []struct {
		name      string
		transform func(string) string
		inMod     func(quickstartInputs) quickstartInputs
	}{
		{
			name: "variant_prose_and_comment_rewording",
			transform: func(s string) string {
				s = swapOnce(s, "(it must already exist before running Terraform)", "(use a pre-existing GCS bucket before running Terraform)")
				s = swapOnce(s, "dataset: false                # Disable auto_create when Terraform owns tables/views", "dataset: false")
				// Toggle only the NOTE occurrence so the Cloud Run inline-code
				// image reference remains available for inline-code negative
				// controls and the transform stays strictly self-inverse.
				s = swapOnce(s, "release image `"+imgRef+"` or build", "release image "+imgRef+". Or build")
				return s
			},
		},
		{
			name: "variant_start_instead_of_either_run",
			transform: func(s string) string {
				return swapOnce(s, "either run `gcloud run services proxy", "start `gcloud run services proxy")
			},
		},
		{
			name: "variant_export_and_braced_otlp_http_url",
			transform: func(s string) string {
				if otlpPlainAssignRE.MatchString(s) {
					s = otlpPlainAssignRE.ReplaceAllLiteralString(s, "export OTLP_HTTP_URL=")
				} else if otlpExportAssignRE.MatchString(s) {
					s = otlpExportAssignRE.ReplaceAllLiteralString(s, "OTLP_HTTP_URL=")
				}
				s = swapOnce(s, `"$OTLP_HTTP_URL/v1/logs"`, `"${OTLP_HTTP_URL}/v1/logs"`)
				return s
			},
		},
		{
			name: "variant_wrapped_offload_bucket_bullet",
			transform: func(s string) string {
				return swapOnce(s, ", and set `offload.bucket`", ",\n  and set `offload.bucket`")
			},
		},
		{
			name:      "variant_bq_explicit_string_parameter_type",
			transform: toggleBQParamStringType,
		},
		{
			name:      "variant_bq_spaced_parameter_flags",
			transform: toggleBQParamFlagSeparator,
		},
		{
			name: "variant_gke_braced_project_and_spaced_role",
			transform: func(s string) string {
				s = swapOnce(s, "--role=roles/iam.workloadIdentityUser", "--role roles/iam.workloadIdentityUser")
				s = swapOnce(s, "$GKE_PROJECT.svc.id.goog", "${GKE_PROJECT}.svc.id.goog")
				s = swapOnce(s, "@$BQ_PROJECT.iam.gserviceaccount.com", "@${BQ_PROJECT}.iam.gserviceaccount.com")
				return s
			},
		},
		{
			name:      "variant_reordered_helm_three_signals",
			transform: reverseHelmThreeSignalsOrder,
		},
		{
			name: "variant_simultaneous_version_bump",
			transform: func(s string) string {
				return strings.ReplaceAll(s, imgRef, "ghcr.io/googlecloudplatform/bq-otel-collector:"+bumpedTag)
			},
			inMod: func(orig quickstartInputs) quickstartInputs {
				cp := orig
				cp.helmValues = map[string]any{
					"image":    map[string]any{"tag": bumpedTag},
					"bigquery": orig.helmValues["bigquery"],
				}
				cp.helmChart = map[string]any{
					"appVersion": bumpedTag,
				}
				return cp
			},
		},
	}

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			variantDoc := v.transform(base)
			if variantDoc == base {
				t.Fatalf("variant %s did not modify quickstart.md", v.name)
			}
			variantIn := in
			if v.inMod != nil {
				variantIn = v.inMod(in)
			}
			verifyQuickstartMutations(t, variantDoc, variantIn)
		})
	}

	t.Run("variant_fenced_shell_image_ref_followed_by_semicolon", func(t *testing.T) {
		withSemi := strings.Replace(base, "terraform -chdir=deploy/terraform init", "docker pull "+imgRef+"; echo ok\nterraform -chdir=deploy/terraform init", 1)
		if withSemi == base {
			t.Fatal("failed to insert semicolon-terminated docker pull into quickstart.md")
		}
		if probs := quickstartProblems(t, withSemi, in); len(probs) != 0 {
			t.Errorf("valid shell image ref followed by unquoted `;` unexpectedly rejected: %v", probs)
		}
		for _, tc := range []struct {
			name string
			line string
		}{
			{name: "double_quoted_semicolon_in_shell", line: `docker pull "` + imgRef + `;"`},
			{name: "single_quoted_semicolon_in_shell", line: `docker pull '` + imgRef + `;'`},
		} {
			badQuoted := strings.Replace(base, "terraform -chdir=deploy/terraform init", tc.line+"\nterraform -chdir=deploy/terraform init", 1)
			if probs := quickstartProblems(t, badQuoted, in); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "container image reference")
			}) {
				t.Errorf("%s was not rejected: %v", tc.name, probs)
			}
		}
	})

	t.Run("variant_renamed_helm_release_with_matching_ksa", func(t *testing.T) {
		renamed := helmInstallLineRE.ReplaceAllString(base, "helm install my-otel deploy/helm/bigquery-otel-collector")
		renamedWithKSA := gkeMemberBracketRE.ReplaceAllString(renamed, "$1[<namespace>/my-otel"+in.helmKSASuffix+"]")
		if renamedWithKSA == base {
			t.Fatal("failed to construct renamed Helm release doc")
		}
		if probs := quickstartProblems(t, renamedWithKSA, in); len(probs) != 0 {
			t.Errorf("renamed Helm release with matching concrete KSA rejected: %v", probs)
		}
		verifyQuickstartMutations(t, renamedWithKSA, in)
		// Concrete `default` namespace with omitted --namespace must be rejected (Helm uses kubeconfig context).
		omittedNSDefaultMember := gkeMemberBracketRE.ReplaceAllString(renamed, "$1[default/my-otel"+in.helmKSASuffix+"]")
		if probs := quickstartProblems(t, omittedNSDefaultMember, in); !slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "--member =")
		}) {
			t.Errorf("hardcoded default namespace without explicit -n default was not rejected: %v", probs)
		}
		// Concrete `default` namespace with explicit `-n default` must pass (static + live + full mutations).
		explicitDefaultNS := helmInstallLineRE.ReplaceAllString(base, "helm install my-otel deploy/helm/bigquery-otel-collector -n default")
		defaultNSWithKSA := gkeMemberBracketRE.ReplaceAllString(explicitDefaultNS, "$1[default/my-otel"+in.helmKSASuffix+"]")
		if probs := quickstartProblems(t, defaultNSWithKSA, in); len(probs) != 0 {
			t.Errorf("renamed Helm release with explicit -n default rejected: %v", probs)
		}
		renamedWrongKSA := gkeMemberBracketRE.ReplaceAllString(renamed, "$1[<namespace>/otel-collector"+in.helmKSASuffix+"]")
		if probs := quickstartProblems(t, renamedWrongKSA, in); !slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "--member =")
		}) {
			t.Errorf("renamed Helm release with stale otel-collector-sa KSA was not rejected: %v", probs)
		}
	})

	t.Run("variant_default_namespace_and_trailing_comment_on_gke_binding", func(t *testing.T) {
		// Concrete default/otel-collector-sa without explicit -n default must be rejected.
		withoutExplicitNS := gkeMemberBracketRE.ReplaceAllString(base, "$1[default/"+in.tfDefaultServiceAccountID+in.helmKSASuffix+"]")
		if probs := quickstartProblems(t, withoutExplicitNS, in); !slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "--member =")
		}) {
			t.Errorf("concrete default namespace without -n default was not rejected: %v", probs)
		}
		// With explicit `-n default`, concrete default/otel-collector-sa plus trailing shell comment must pass.
		withExplicitDefaultNS := helmInstallLineRE.ReplaceAllString(base, "helm install otel-collector deploy/helm/bigquery-otel-collector -n default")
		withDefaultNS := gkeMemberBracketRE.ReplaceAllString(withExplicitDefaultNS, "$1[default/"+in.tfDefaultServiceAccountID+in.helmKSASuffix+"]")
		withDefaultNSAndComment := strings.Replace(
			withDefaultNS,
			`[default/`+in.tfDefaultServiceAccountID+in.helmKSASuffix+`]"`,
			`[default/`+in.tfDefaultServiceAccountID+in.helmKSASuffix+`]" # bind GKE KSA`,
			1,
		)
		if withDefaultNSAndComment == base {
			t.Fatal("failed to construct default-namespace + trailing-comment GKE binding variant")
		}
		if probs := quickstartProblems(t, withDefaultNSAndComment, in); len(probs) != 0 {
			t.Errorf("explicit -n default + concrete default namespace + trailing comment on GKE binding rejected: %v", probs)
		}
		// Attached short flag `-nobservability` must accept observability and reject default.
		withAttachedNS := helmInstallLineRE.ReplaceAllString(base, "helm install otel-collector deploy/helm/bigquery-otel-collector -nobservability")
		goodAttachedNS := gkeMemberBracketRE.ReplaceAllString(withAttachedNS, "$1[observability/"+in.tfDefaultServiceAccountID+in.helmKSASuffix+"]")
		if probs := quickstartProblems(t, goodAttachedNS, in); len(probs) != 0 {
			t.Errorf("attached -nobservability with matching observability namespace rejected: %v", probs)
		}
		badAttachedNS := gkeMemberBracketRE.ReplaceAllString(withAttachedNS, "$1[default/"+in.tfDefaultServiceAccountID+in.helmKSASuffix+"]")
		if probs := quickstartProblems(t, badAttachedNS, in); !slices.ContainsFunc(probs, func(p string) bool {
			return strings.Contains(p, "--member =")
		}) {
			t.Errorf("attached -nobservability with mismatched default namespace was not rejected: %v", probs)
		}
	})

	t.Run("variant_helm_install_with_flags_and_namespace", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			helmCmd  string
			goodKSA  string
			staleKSA string
			wrongNS  string
		}{
			{
				name:     "wait_flag_before_release_and_short_namespace",
				helmCmd:  "helm install --wait telemetry deploy/helm/bigquery-otel-collector -n telemetry-ns",
				goodKSA:  "[telemetry-ns/telemetry" + in.helmKSASuffix + "]",
				staleKSA: "[telemetry-ns/otel-collector" + in.helmKSASuffix + "]",
				wrongNS:  "[wrong-ns/telemetry" + in.helmKSASuffix + "]",
			},
			{
				name:     "upgrade_install_with_long_namespace_equals",
				helmCmd:  "helm upgrade --install --wait --create-namespace telemetry deploy/helm/bigquery-otel-collector --namespace=telemetry-ns",
				goodKSA:  "[telemetry-ns/telemetry" + in.helmKSASuffix + "]",
				staleKSA: "[telemetry-ns/otel-collector" + in.helmKSASuffix + "]",
				wrongNS:  "[wrong-ns/telemetry" + in.helmKSASuffix + "]",
			},
			{
				name:     "upgrade_install_equals_true_with_namespace",
				helmCmd:  "helm upgrade --install=true --wait telemetry deploy/helm/bigquery-otel-collector --namespace=telemetry-ns",
				goodKSA:  "[telemetry-ns/telemetry" + in.helmKSASuffix + "]",
				staleKSA: "[telemetry-ns/otel-collector" + in.helmKSASuffix + "]",
				wrongNS:  "[wrong-ns/telemetry" + in.helmKSASuffix + "]",
			},
			{
				name:     "custom_serviceAccount_name_overrides_release_sa",
				helmCmd:  "helm install --wait telemetry deploy/helm/bigquery-otel-collector -n telemetry-ns --set serviceAccount.name=custom-ksa",
				goodKSA:  "[telemetry-ns/custom-ksa]",
				staleKSA: "[telemetry-ns/telemetry" + in.helmKSASuffix + "]",
				wrongNS:  "[wrong-ns/custom-ksa]",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				docWithFlags := helmInstallLineRE.ReplaceAllString(base, tc.helmCmd)
				if docWithFlags == base {
					t.Fatalf("failed to rewrite helm install for %s", tc.name)
				}
				good := gkeMemberBracketRE.ReplaceAllString(docWithFlags, "$1"+tc.goodKSA)
				if probs := quickstartProblems(t, good, in); len(probs) != 0 {
					t.Errorf("%s valid %s rejected: %v", tc.name, tc.goodKSA, probs)
				}
				stale := gkeMemberBracketRE.ReplaceAllString(docWithFlags, "$1"+tc.staleKSA)
				if probs := quickstartProblems(t, stale, in); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "--member =")
				}) {
					t.Errorf("%s stale %s was not rejected: %v", tc.name, tc.staleKSA, probs)
				}
				wrongNS := gkeMemberBracketRE.ReplaceAllString(docWithFlags, "$1"+tc.wrongNS)
				if probs := quickstartProblems(t, wrongNS, in); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "--member =")
				}) {
					t.Errorf("%s wrong namespace %s was not rejected: %v", tc.name, tc.wrongNS, probs)
				}
			})
		}
		// End-to-end quickstartProblems + live execution tests using a symlinked temp repo
		// (real repoRoot stays untouched) for repo-local -f values, external -f values,
		// and multi-entry --set-json overrides.
		t.Run("values_file_serviceAccount_name_and_external_fail_closed", func(t *testing.T) {
			tmpRoot := stageTempQuickstartRepo(t, in.repoRoot)
			valuesRel := "custom-values.yaml"
			if err := os.WriteFile(filepath.Join(tmpRoot, valuesRel), []byte("serviceAccount:\n  name: values-file-ksa\n"), 0o600); err != nil {
				t.Fatalf("writing temp values file: %v", err)
			}
			tmpIn := in
			tmpIn.repoRoot = tmpRoot

			withRepoValues := helmInstallLineRE.ReplaceAllString(base, "helm install otel-collector deploy/helm/bigquery-otel-collector -f deploy/helm/bigquery-otel-collector/values-high-volume-logs.yaml")
			if probs := quickstartProblems(t, withRepoValues, tmpIn); len(probs) != 0 {
				t.Errorf("checked-in repo values-high-volume-logs.yaml rejected: %v", probs)
			}
			withExternalValues := helmInstallLineRE.ReplaceAllString(base, "helm install otel-collector deploy/helm/bigquery-otel-collector -f values.yaml")
			if probs := quickstartProblems(t, withExternalValues, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "cannot statically verify KSA identity")
			}) {
				t.Errorf("external unreadable -f values.yaml without --set serviceAccount.name was not rejected: %v", probs)
			}
			// End-to-end quickstartProblems with repo-local -f custom-values.yaml overriding serviceAccount.name.
			withCustomValues := helmInstallLineRE.ReplaceAllString(base, "helm install otel-collector deploy/helm/bigquery-otel-collector -f "+valuesRel)
			staleCustomValues := gkeMemberBracketRE.ReplaceAllString(withCustomValues, "$1[<namespace>/otel-collector"+in.helmKSASuffix+"]")
			if probs := quickstartProblems(t, staleCustomValues, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "--member =")
			}) {
				t.Errorf("stale otel-collector-sa was not rejected end-to-end when -f custom-values.yaml overrode serviceAccount.name: %v", probs)
			}
			goodCustomValues := gkeMemberBracketRE.ReplaceAllString(withCustomValues, "$1[<namespace>/values-file-ksa]")
			if probs := quickstartProblems(t, goodCustomValues, tmpIn); len(probs) != 0 {
				t.Errorf("matching values-file-ksa rejected end-to-end: %v", probs)
			}
			// End-to-end multi-entry --set-json overrides.
			for _, tc := range []struct {
				name    string
				setJSON string
				ksa     string
			}{
				{
					name:    "set_json_multi_key",
					setJSON: `--set-json 'replicaCount=2,serviceAccount.name="json-ksa"'`,
					ksa:     "json-ksa",
				},
				{
					name:    "set_json_nested_object",
					setJSON: `--set-json 'bigquery.dataset="otel",serviceAccount={"name":"json-obj-ksa"}'`,
					ksa:     "json-obj-ksa",
				},
			} {
				withSetJSON := helmInstallLineRE.ReplaceAllString(base, "helm install otel-collector deploy/helm/bigquery-otel-collector "+tc.setJSON)
				staleJSON := gkeMemberBracketRE.ReplaceAllString(withSetJSON, "$1[<namespace>/otel-collector"+in.helmKSASuffix+"]")
				if probs := quickstartProblems(t, staleJSON, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "--member =")
				}) {
					t.Errorf("%s stale otel-collector-sa was not rejected end-to-end: %v", tc.name, probs)
				}
				goodJSON := gkeMemberBracketRE.ReplaceAllString(withSetJSON, "$1[<namespace>/"+tc.ksa+"]")
				if probs := quickstartProblems(t, goodJSON, tmpIn); len(probs) != 0 {
					t.Errorf("%s matching %s rejected end-to-end: %v", tc.name, tc.ksa, probs)
				}
			}
			// End-to-end HELM_NAMESPACE exported & inline overrides (default namespace rejected, observability accepted).
			for _, tc := range []struct {
				name    string
				helmCmd string
			}{
				{
					name:    "export_helm_namespace",
					helmCmd: "export HELM_NAMESPACE=observability\n  helm install otel-collector deploy/helm/bigquery-otel-collector",
				},
				{
					name:    "inline_helm_namespace",
					helmCmd: "HELM_NAMESPACE=observability helm install otel-collector deploy/helm/bigquery-otel-collector",
				},
			} {
				withHelmNS := helmInstallLineRE.ReplaceAllString(base, tc.helmCmd)
				defaultNS := gkeMemberBracketRE.ReplaceAllString(withHelmNS, "$1[default/otel-collector"+in.helmKSASuffix+"]")
				if probs := quickstartProblems(t, defaultNS, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "--member =")
				}) {
					t.Errorf("%s failed to reject default namespace when HELM_NAMESPACE=observability is set: %v", tc.name, probs)
				}
				obsNS := gkeMemberBracketRE.ReplaceAllString(withHelmNS, "$1[observability/otel-collector"+in.helmKSASuffix+"]")
				if probs := quickstartProblems(t, obsNS, tmpIn); len(probs) != 0 {
					t.Errorf("%s rejected matching observability namespace: %v", tc.name, probs)
				}
			}
			// End-to-end reused GKE_NAMESPACE (uppercase and lowercase `ns`) variable across helm install and GKE binding (static + live).
			withReusedNS := helmInstallLineRE.ReplaceAllLiteralString(base, "export GKE_NAMESPACE=observability\n  helm install otel-collector deploy/helm/bigquery-otel-collector -n \"$GKE_NAMESPACE\"")
			withReusedNSBinding := gkeMemberBracketRE.ReplaceAllString(withReusedNS, "$1[$$GKE_NAMESPACE/otel-collector"+in.helmKSASuffix+"]")
			if probs := quickstartProblems(t, withReusedNSBinding, tmpIn); len(probs) != 0 {
				t.Errorf("reused export GKE_NAMESPACE=observability across helm install and GKE binding rejected: %v", probs)
			}
			withReusedLowerNS := helmInstallLineRE.ReplaceAllLiteralString(base, "export ns=observability\n  helm install otel-collector deploy/helm/bigquery-otel-collector -n \"$ns\"")
			withReusedLowerNSBinding := gkeMemberBracketRE.ReplaceAllString(withReusedLowerNS, "$1[$$ns/otel-collector"+in.helmKSASuffix+"]")
			if probs := quickstartProblems(t, withReusedLowerNSBinding, tmpIn); len(probs) != 0 {
				t.Errorf("reused lowercase export ns=observability across helm install and GKE binding rejected: %v", probs)
			}
			mismatchedReusedNS := helmInstallLineRE.ReplaceAllLiteralString(base, "export GKE_NAMESPACE=observability\n  helm install otel-collector deploy/helm/bigquery-otel-collector -n telemetry-ns")
			mismatchedReusedNSBinding := gkeMemberBracketRE.ReplaceAllString(mismatchedReusedNS, "$1[$$GKE_NAMESPACE/otel-collector"+in.helmKSASuffix+"]")
			if probs := quickstartProblems(t, mismatchedReusedNSBinding, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "--member =")
			}) {
				t.Errorf("mismatched reused GKE_NAMESPACE=observability vs helm -n telemetry-ns was not rejected: %v", probs)
			}
			// End-to-end chart path variable in helm install: stale otel-collector-sa rejected, telemetry-sa accepted.
			withChartVar := helmInstallLineRE.ReplaceAllLiteralString(base, "CHART=deploy/helm/bigquery-otel-collector\n  helm install telemetry \"$CHART\"")
			staleChartVar := gkeMemberBracketRE.ReplaceAllString(withChartVar, "$1[<namespace>/otel-collector"+in.helmKSASuffix+"]")
			if probs := quickstartProblems(t, staleChartVar, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "--member =")
			}) {
				t.Errorf("CHART var helm install with stale <namespace>/otel-collector-sa was not rejected: %v", probs)
			}
			goodChartVar := gkeMemberBracketRE.ReplaceAllString(withChartVar, "$1[<namespace>/telemetry"+in.helmKSASuffix+"]")
			if probs := quickstartProblems(t, goodChartVar, tmpIn); len(probs) != 0 {
				t.Errorf("CHART var helm install with matching <namespace>/telemetry-sa rejected: %v", probs)
			}
			// End-to-end guide setting PATH=/usr/bin:/bin must not clobber the runner's private stub PATH.
			withGuidePATH := strings.Replace(
				base,
				"export BQ_LOCATION=\"US\"",
				"export BQ_LOCATION=\"US\"\nexport PATH=\"/usr/bin:/bin\"",
				1,
			)
			if probs := quickstartProblems(t, withGuidePATH, tmpIn); len(probs) != 0 {
				t.Errorf("guide exporting PATH=/usr/bin:/bin unexpectedly failed quickstartProblems: %v", probs)
			}
			// End-to-end cross-fence `export GSA_EMAIL="otel-collector@$BQ_PROJECT.iam.gserviceaccount.com"`
			// must expand `$BQ_PROJECT` against the live sentinel while staying symbolic for static checks.
			withCrossFenceGSA := strings.Replace(
				base,
				"export BQ_LOCATION=\"US\"",
				"export BQ_LOCATION=\"US\"\nexport GSA_EMAIL=\""+in.tfDefaultServiceAccountID+"@$BQ_PROJECT.iam.gserviceaccount.com\"",
				1,
			)
			withCrossFenceGSA = strings.Replace(
				withCrossFenceGSA,
				`gcloud iam service-accounts add-iam-policy-binding "`+in.tfDefaultServiceAccountID+`@$BQ_PROJECT.iam.gserviceaccount.com"`,
				`gcloud iam service-accounts add-iam-policy-binding "$GSA_EMAIL"`,
				1,
			)
			if !strings.Contains(withCrossFenceGSA, `add-iam-policy-binding "$GSA_EMAIL"`) {
				t.Fatal("failed to construct cross-fence GSA_EMAIL variant")
			}
			if probs := quickstartProblems(t, withCrossFenceGSA, tmpIn); len(probs) != 0 {
				t.Errorf("cross-fence GSA_EMAIL expansion failed quickstartProblems: %v", probs)
			}
			withWrongCrossFenceGSA := strings.Replace(
				withCrossFenceGSA,
				`export GSA_EMAIL="`+in.tfDefaultServiceAccountID+`@$BQ_PROJECT.iam.gserviceaccount.com"`,
				`export GSA_EMAIL="wrong-sa@$BQ_PROJECT.iam.gserviceaccount.com"`,
				1,
			)
			if withWrongCrossFenceGSA == withCrossFenceGSA {
				t.Fatal("failed to construct wrong cross-fence GSA_EMAIL variant")
			}
			if probs := quickstartProblems(t, withWrongCrossFenceGSA, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "must target exact GCP service account")
			}) {
				t.Errorf("wrong cross-fence GSA_EMAIL was not rejected: %v", probs)
			}
			// End-to-end cross-fence `MEMBER` referencing `$GKE_PROJECT` BEFORE `GKE_PROJECT`
			// is defaulted must FAIL under unset-GKE_PROJECT live fallback simulation (just
			// like a real fresh shell where `$GKE_PROJECT` expands to empty), whereas assigning
			// `MEMBER` AFTER `GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"` must PASS.
			const origMemberArg = `--member="serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]"`
			memberBeforeGKEProj := strings.Replace(
				base,
				"export BQ_LOCATION=\"US\"",
				"export BQ_LOCATION=\"US\"\nexport MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"",
				1,
			)
			memberBeforeGKEProj = strings.Replace(memberBeforeGKEProj, origMemberArg, `--member="$MEMBER"`, 1)
			if !strings.Contains(memberBeforeGKEProj, `--member="$MEMBER"`) {
				t.Fatal("failed to construct MEMBER-before-GKE_PROJECT variant")
			}
			probs := quickstartProblems(t, memberBeforeGKEProj, tmpIn)
			if !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "captured $GKE_PROJECT before GKE_PROJECT was defaulted")
			}) {
				t.Errorf("static check did not reject cross-fence MEMBER using unset $GKE_PROJECT before default: %v", probs)
			}
			if runtime.GOOS != "windows" {
				// Assert the live-fallback runtime error independently so rolling back
				// ONLY the live replay cannot be masked by the static error above.
				if !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, `got --member="serviceAccount:.svc.id.goog[`)
				}) {
					t.Errorf("live fallback execution did not record empty $GKE_PROJECT in --member: %v", probs)
				}
			}
			// Single `export GKE_PROJECT=... MEMBER="$GKE_PROJECT..."` fails in live bash/sh too.
			singleExportMember := strings.Replace(
				base,
				"export BQ_LOCATION=\"US\"",
				"export BQ_LOCATION=\"US\"\nexport GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\" MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"",
				1,
			)
			singleExportMember = strings.Replace(singleExportMember, origMemberArg, `--member="$MEMBER"`, 1)
			if seProbs := quickstartProblems(t, singleExportMember, tmpIn); !slices.ContainsFunc(seProbs, func(p string) bool {
				return strings.Contains(p, "captured $GKE_PROJECT before GKE_PROJECT was defaulted")
			}) || (runtime.GOOS != "windows" && !slices.ContainsFunc(seProbs, func(p string) bool {
				return strings.Contains(p, `got --member="serviceAccount:.svc.id.goog[`)
			})) {
				t.Errorf("single-export GKE_PROJECT + MEMBER simultaneous expansion was not rejected statically and live: %v", seProbs)
			}
			memberAfterEarlyDefault := strings.Replace(
				base,
				"export BQ_LOCATION=\"US\"",
				"export BQ_LOCATION=\"US\"\nexport GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"\nexport MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"",
				1,
			)
			memberAfterEarlyDefault = strings.Replace(memberAfterEarlyDefault, origMemberArg, `--member="$MEMBER"`, 1)
			if probs := quickstartProblems(t, memberAfterEarlyDefault, tmpIn); len(probs) != 0 {
				t.Errorf("cross-fence MEMBER assigned after GKE_PROJECT default rejected: %v", probs)
			}
			memberAfterColonEqDefault := strings.Replace(
				base,
				"export BQ_LOCATION=\"US\"",
				"export BQ_LOCATION=\"US\"\nexport GKE_PROJECT=\"${GKE_PROJECT:=$BQ_PROJECT}\"\nexport MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"",
				1,
			)
			memberAfterColonEqDefault = strings.Replace(memberAfterColonEqDefault, origMemberArg, `--member="$MEMBER"`, 1)
			if probs := quickstartProblems(t, memberAfterColonEqDefault, tmpIn); len(probs) != 0 {
				t.Errorf("cross-fence MEMBER assigned after GKE_PROJECT:=$BQ_PROJECT rejected: %v", probs)
			}
			// Valid `: "${GKE_PROJECT:=$BQ_PROJECT}"` and `if [ -z "${GKE_PROJECT:-}" ]`
			// conditional defaults must pass both in-fence and in earlier fences.
			for _, tc := range []struct {
				name        string
				replacement string
			}{
				{
					name:        "colon_noop_in_fence",
					replacement: `: "${GKE_PROJECT:=$BQ_PROJECT}"`,
				},
				{
					name:        "single_line_if_z_in_fence",
					replacement: `if [ -z "${GKE_PROJECT:-}" ]; then export GKE_PROJECT="$BQ_PROJECT"; fi`,
				},
				{
					name:        "multiline_double_bracket_if_z_in_fence",
					replacement: "if [[ -z \"${GKE_PROJECT:-}\" ]]; then\n    export GKE_PROJECT=\"$BQ_PROJECT\"\n  fi",
				},
				{
					name:        "short_circuit_z_in_fence",
					replacement: `[ -z "${GKE_PROJECT:-}" ] && export GKE_PROJECT="$BQ_PROJECT" || true`,
				},
			} {
				docVar := strings.Replace(base, `export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"`, tc.replacement, 1)
				if docVar == base {
					t.Fatalf("failed to build %s variant", tc.name)
				}
				if probs := quickstartProblems(t, docVar, tmpIn); len(probs) != 0 {
					t.Errorf("valid GKE_PROJECT default (%s) rejected end-to-end: %v", tc.name, probs)
				}
			}
			for _, tc := range []struct {
				name         string
				earlyDefault string
			}{
				{
					name:         "early_colon_noop_before_member",
					earlyDefault: `: "${GKE_PROJECT:=$BQ_PROJECT}"`,
				},
				{
					name:         "early_if_z_before_member",
					earlyDefault: `if [ -z "${GKE_PROJECT:-}" ]; then export GKE_PROJECT="$BQ_PROJECT"; fi`,
				},
			} {
				docVar := strings.Replace(
					base,
					"export BQ_LOCATION=\"US\"",
					"export BQ_LOCATION=\"US\"\n"+tc.earlyDefault+"\nexport MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"",
					1,
				)
				docVar = strings.Replace(docVar, origMemberArg, `--member="$MEMBER"`, 1)
				if probs := quickstartProblems(t, docVar, tmpIn); len(probs) != 0 {
					t.Errorf("valid %s rejected end-to-end: %v", tc.name, probs)
				}
			}
			// Empty default `export GKE_PROJECT="${GKE_PROJECT:-}"` and inverted `-n` guard must fail.
			emptyGKEProjDoc := strings.Replace(base, `export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"`, `export GKE_PROJECT="${GKE_PROJECT:-}"`, 1)
			if probs := quickstartProblems(t, emptyGKEProjDoc, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "must define GKE_PROJECT")
			}) {
				t.Errorf("empty GKE_PROJECT=${GKE_PROJECT:-} was not rejected: %v", probs)
			}
			wrongGuardDoc := strings.Replace(base, `export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"`, "if [ -n \"${GKE_PROJECT:-}\" ]; then\n    export GKE_PROJECT=\"$BQ_PROJECT\"\n  fi", 1)
			if probs := quickstartProblems(t, wrongGuardDoc, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, `must not force GKE_PROJECT="$BQ_PROJECT"`)
			}) {
				t.Errorf("inverted if [ -n ... ] forcing GKE_PROJECT=$BQ_PROJECT was not rejected: %v", probs)
			}
			singleQuotedColonNoopDoc := strings.Replace(base, `export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"`, `: '${GKE_PROJECT:=$BQ_PROJECT}'`, 1)
			if probs := quickstartProblems(t, singleQuotedColonNoopDoc, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "wraps GKE_PROJECT variable expansion in single quotes")
			}) {
				t.Errorf("single-quoted : '${GKE_PROJECT:=$BQ_PROJECT}' was not rejected: %v", probs)
			}
			// Disjunctive `if [ -z "${GKE_PROJECT:-}" ] || [ -n "$BQ_PROJECT" ]` overwrites set GKE_PROJECT.
			disjOrGuardDoc := strings.Replace(base, `export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"`, `if [ -z "${GKE_PROJECT:-}" ] || [ -n "$BQ_PROJECT" ]; then export GKE_PROJECT="$BQ_PROJECT"; fi`, 1)
			if probs := quickstartProblems(t, disjOrGuardDoc, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, `must not force GKE_PROJECT="$BQ_PROJECT"`)
			}) {
				t.Errorf("disjunctive if [ -z GKE_PROJECT ] || [ -n BQ_PROJECT ] was not rejected: %v", probs)
			}
			// Unreachable conditional `if [ "${NEVER_SET:-}" = 1 ]` before MEMBER must fail both statically and live.
			unreachableBeforeMember := strings.Replace(
				base,
				"export BQ_LOCATION=\"US\"",
				"export BQ_LOCATION=\"US\"\nif [ \"${NEVER_SET:-}\" = 1 ]; then export GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"; fi\nexport MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"",
				1,
			)
			unreachableBeforeMember = strings.Replace(unreachableBeforeMember, origMemberArg, `--member="$MEMBER"`, 1)
			if uProbs := quickstartProblems(t, unreachableBeforeMember, tmpIn); !slices.ContainsFunc(uProbs, func(p string) bool {
				return strings.Contains(p, "captured $GKE_PROJECT before GKE_PROJECT was defaulted")
			}) || (runtime.GOOS != "windows" && !slices.ContainsFunc(uProbs, func(p string) bool {
				return strings.Contains(p, `got --member="serviceAccount:.svc.id.goog[`)
			})) {
				t.Errorf("unreachable conditional GKE_PROJECT default before MEMBER was not rejected statically and live: %v", uProbs)
			}
			unreachableInFence := strings.Replace(base, `export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"`, `if [ "${NEVER_SET:-}" = 1 ]; then export GKE_PROJECT="${GKE_PROJECT:-$BQ_PROJECT}"; fi`, 1)
			if probs := quickstartProblems(t, unreachableInFence, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "must define GKE_PROJECT")
			}) {
				t.Errorf("unreachable conditional GKE_PROJECT default in fence was not rejected: %v", probs)
			}
			memberAfterInFenceDefault := strings.Replace(
				base,
				"export GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"",
				"export GKE_PROJECT=\"${GKE_PROJECT:-$BQ_PROJECT}\"\n  export MEMBER=\"serviceAccount:$GKE_PROJECT.svc.id.goog[<namespace>/<release>-sa]\"",
				1,
			)
			memberAfterInFenceDefault = strings.Replace(memberAfterInFenceDefault, origMemberArg, `--member="$MEMBER"`, 1)
			if probs := quickstartProblems(t, memberAfterInFenceDefault, tmpIn); len(probs) != 0 {
				t.Errorf("in-fence MEMBER assigned after GKE_PROJECT default rejected: %v", probs)
			}
			// End-to-end clustered Helm `-in <ns>` and `-in<ns>` plus dangling `-n`/`--namespace`/`-in`.
			for _, tc := range []struct {
				name    string
				helmCmd string
			}{
				{
					name:    "clustered_in_spaced_namespace",
					helmCmd: "helm upgrade -in observability otel-collector deploy/helm/bigquery-otel-collector",
				},
				{
					name:    "clustered_in_attached_namespace",
					helmCmd: "helm upgrade -inobservability otel-collector deploy/helm/bigquery-otel-collector",
				},
			} {
				withClustered := helmInstallLineRE.ReplaceAllString(base, tc.helmCmd)
				goodClustered := gkeMemberBracketRE.ReplaceAllString(withClustered, "$1[observability/"+in.tfDefaultServiceAccountID+in.helmKSASuffix+"]")
				if probs := quickstartProblems(t, goodClustered, tmpIn); len(probs) != 0 {
					t.Errorf("%s matching observability rejected: %v", tc.name, probs)
				}
				badClustered := gkeMemberBracketRE.ReplaceAllString(withClustered, "$1[default/"+in.tfDefaultServiceAccountID+in.helmKSASuffix+"]")
				if probs := quickstartProblems(t, badClustered, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "--member =")
				}) {
					t.Errorf("%s mismatched default namespace was not rejected: %v", tc.name, probs)
				}
			}
			// Test both true end-of-command dangling flags (direct extractHelmInstallTarget)
			// and flag-followed dangling flags (end-to-end quickstartProblems).
			for _, danglingCmd := range []string{
				"helm install otel-collector deploy/helm/bigquery-otel-collector -n",
				"helm install otel-collector deploy/helm/bigquery-otel-collector --namespace",
				"helm upgrade otel-collector deploy/helm/bigquery-otel-collector -in",
			} {
				_, _, _, directProbs := extractHelmInstallTarget("```bash\n"+danglingCmd+"\n```\n", tmpRoot, in.tfDefaultServiceAccountID)
				if !slices.ContainsFunc(directProbs, func(p string) bool {
					return strings.Contains(p, "dangling")
				}) {
					t.Errorf("extractHelmInstallTarget(%q) did not report dangling flag: %v", danglingCmd, directProbs)
				}
				withDangling := helmInstallLineRE.ReplaceAllString(base, danglingCmd)
				if probs := quickstartProblems(t, withDangling, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "dangling")
				}) {
					t.Errorf("dangling Helm namespace flag %q was not rejected end-to-end: %v", danglingCmd, probs)
				}
			}
			// End-to-end validator wiring: direct binary `./bq-otel-validate`, flagged `go run -tags=foo`,
			// and `go -C . run` pass `quickstartProblems`, while `-signals=logs`, `-bogus-flag`, and
			// build-only `go build` fail end-to-end.
			const origValidate = `go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`
			for _, tc := range []struct {
				name string
				cmd  string
			}{
				{
					name: "direct_binary",
					cmd:  `./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				},
				{
					name: "flagged_go_run",
					cmd:  `go run -tags=foo ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				},
				{
					name: "go_dash_C_run",
					cmd:  `go -C . run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				},
				{
					name: "go_dash_C_pkg_dir_dot",
					cmd:  `go -C ./cmd/bq-otel-validate run . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				},
				{
					name: "go_dash_C_cmd_subdir",
					cmd:  `go -C ./cmd run ./bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				},
				{
					name: "env_dash_S_outer_args",
					cmd:  `env -S 'go run ./cmd/bq-otel-validate' -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				},
				{
					name: "env_dash_S_braced_vars",
					cmd:  `env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}"'`,
				},
			} {
				validDoc := strings.Replace(base, origValidate, tc.cmd, 1)
				if probs := quickstartProblems(t, validDoc, tmpIn); len(probs) != 0 {
					t.Errorf("validator %s rejected end-to-end: %v", tc.name, probs)
				}
				narrowedCmd := tc.cmd + " -signals=logs"
				bogusCmd := tc.cmd + " -bogus-flag=true"
				if tc.name == "env_dash_S_braced_vars" {
					narrowedCmd = `env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}" -signals=logs'`
					bogusCmd = `env -S 'go run ./cmd/bq-otel-validate -project="${BQ_PROJECT}" -dataset="${BQ_DATASET}" -bogus-flag=true'`
				}
				narrowedDoc := strings.Replace(base, origValidate, narrowedCmd, 1)
				if probs := quickstartProblems(t, narrowedDoc, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "shared bq-otel-validate command must validate all three signals")
				}) {
					t.Errorf("validator %s with -signals=logs was not caught end-to-end: %v", tc.name, probs)
				}
				bogusFlagDoc := strings.Replace(base, origValidate, bogusCmd, 1)
				if probs := quickstartProblems(t, bogusFlagDoc, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "unknown flag -bogus-flag for cmd/bq-otel-validate")
				}) {
					t.Errorf("validator %s with -bogus-flag was not caught end-to-end: %v", tc.name, probs)
				}
			}
			for _, nonExecCmd := range []string{
				`go build -o ./bq-otel-validate ./cmd/bq-otel-validate`,
				`go run cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				`go run -n ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				`go run -exec true ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				`go run -tags=local -C ./cmd/bq-otel-validate . -project="$BQ_PROJECT" -dataset="$BQ_DATASET"`,
				`env -S 'go run ./cmd/bq-otel-validate -project="$BQ_PROJECT" -dataset="$BQ_DATASET"'`,
				`env -S 'go run ./cmd/bq-otel-validate -project=$1 -dataset=otel'`,
				`env -S "go run ./cmd/bq-otel-validate -project='\${BQ_PROJECT}' -dataset='\${BQ_DATASET}'"`,
			} {
				nonExecDoc := strings.Replace(base, origValidate, nonExecCmd, 1)
				if probs := quickstartProblems(t, nonExecDoc, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "missing bq-otel-validate bash block")
				}) {
					t.Errorf("non-executing/invalid %q was not caught as missing validate block: %v", nonExecCmd, probs)
				}
			}
		})
	})

	t.Run("variant_all_six_helm_three_signal_permutations", func(t *testing.T) {
		perms := [][3]string{
			{"traces", "logs", "metrics"},
			{"traces", "metrics", "logs"},
			{"logs", "traces", "metrics"},
			{"logs", "metrics", "traces"},
			{"metrics", "traces", "logs"},
			{"metrics", "logs", "traces"},
		}
		for _, p := range perms {
			name := p[0] + "_" + p[1] + "_" + p[2]
			t.Run(name, func(t *testing.T) {
				permDoc := rewriteHelmThreeSignalsOrder(base, p[0], p[1], p[2])
				if probs := quickstartProblems(t, permDoc, in); len(probs) != 0 {
					t.Fatalf("permutation %s rejected: %v", name, probs)
				}
				rev := reverseHelmThreeSignalsOrder(permDoc)
				if rev == permDoc {
					t.Fatalf("reverseHelmThreeSignalsOrder was a no-op on permutation %s", name)
				}
				if roundTrip := reverseHelmThreeSignalsOrder(rev); roundTrip != permDoc {
					t.Fatalf("reverseHelmThreeSignalsOrder was not self-inverse on permutation %s", name)
				}
				if probs := quickstartProblems(t, rev, in); len(probs) != 0 {
					t.Fatalf("reversed permutation %s rejected: %v", name, probs)
				}
				// Verify negative controls still mutate and fire from this permutation.
				noCaveat := regexp.MustCompile(`Note that the Helm chart always renders [^\n]+?merged config\. `).ReplaceAllString(permDoc, "")
				if noCaveat == permDoc {
					t.Fatalf("failed to drop Track B caveat on permutation %s", name)
				}
				if probs := quickstartProblems(t, noCaveat, in); !slices.ContainsFunc(probs, func(s string) bool {
					return strings.Contains(s, "Track B prose must distinguish Helm")
				}) {
					t.Fatalf("dropping Track B caveat not rejected on permutation %s: %v", name, probs)
				}
				if name == "metrics_traces_logs" {
					verifyQuickstartMutations(t, permDoc, in)
				}
			})
		}
	})

	t.Run("variant_terraform_service_account_id_override", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			varFlag string
			saID    string
		}{
			{
				name:    "equals_quoted_var_flag",
				varFlag: `-var="service_account_id=otel-collector-v1"`,
				saID:    "otel-collector-v1",
			},
			{
				name:    "space_separated_var_flag",
				varFlag: `-var service_account_id=otel-collector-v1`,
				saID:    "otel-collector-v1",
			},
			{
				name:    "bq_sa_env_var_override",
				varFlag: `-var="service_account_id=$BQ_SA"`,
				saID:    "$BQ_SA",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				withTFVar := strings.Replace(
					base,
					`-var="location=$BQ_LOCATION"`,
					"-var=\"location=$BQ_LOCATION\" \\\n  "+tc.varFlag,
					1,
				)
				if withTFVar == base {
					t.Fatalf("failed to inject %s into terraform apply", tc.varFlag)
				}
				// Keeping the module default GSA when service_account_id is overridden must fail.
				if probs := quickstartProblems(t, withTFVar, in); !slices.ContainsFunc(probs, func(p string) bool {
					return strings.Contains(p, "must target exact GCP service account")
				}) {
					t.Fatalf("stale default GSA not rejected when %s is set: %v", tc.varFlag, probs)
				}
				// Updating the GKE binding GSA to match the overridden service_account_id must pass.
				matched := strings.Replace(
					withTFVar,
					`"`+in.tfDefaultServiceAccountID+`@`,
					`"`+tc.saID+`@`,
					1,
				)
				if probs := quickstartProblems(t, matched, in); len(probs) != 0 {
					t.Fatalf("matching overridden service_account_id GSA rejected: %v", probs)
				}
				if tc.name == "equals_quoted_var_flag" {
					verifyQuickstartMutations(t, matched, in)
				}
			})
		}
		t.Run("tf_var_env_export_override", func(t *testing.T) {
			withTFEnv := strings.Replace(
				base,
				"export BQ_LOCATION=\"US\"",
				"export BQ_LOCATION=\"US\"\nexport TF_VAR_service_account_id=telemetry-prod",
				1,
			)
			if withTFEnv == base {
				t.Fatal("failed to inject TF_VAR_service_account_id into Section 1 bash block")
			}
			if probs := quickstartProblems(t, withTFEnv, in); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "must target exact GCP service account")
			}) {
				t.Fatalf("stale default GSA not rejected when TF_VAR_service_account_id=telemetry-prod is exported: %v", probs)
			}
			matched := strings.Replace(withTFEnv, `"`+in.tfDefaultServiceAccountID+`@`, `"telemetry-prod@`, 1)
			if probs := quickstartProblems(t, matched, in); len(probs) != 0 {
				t.Fatalf("matching TF_VAR_service_account_id GSA rejected: %v", probs)
			}
		})
		t.Run("external_var_file_fails_closed", func(t *testing.T) {
			withExtVarFile := strings.Replace(
				base,
				`-var="location=$BQ_LOCATION"`,
				"-var=\"location=$BQ_LOCATION\" \\\n  -var-file=prod.tfvars",
				1,
			)
			if probs := quickstartProblems(t, withExtVarFile, in); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "-var-file=")
			}) {
				t.Fatalf("external -var-file=prod.tfvars was not rejected: %v", probs)
			}
			// External -var-file AFTER -var must also fail closed end-to-end.
			withVarThenExtVarFile := strings.Replace(
				base,
				`-var="location=$BQ_LOCATION"`,
				"-var=\"location=$BQ_LOCATION\" \\\n  -var=\"service_account_id="+in.tfDefaultServiceAccountID+"\" \\\n  -var-file=prod.tfvars",
				1,
			)
			if probs := quickstartProblems(t, withVarThenExtVarFile, in); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "-var-file=")
			}) {
				t.Fatalf("-var followed by external -var-file=prod.tfvars was not rejected: %v", probs)
			}
		})
		t.Run("repo_local_var_file_chdir_and_left_to_right_e2e", func(t *testing.T) {
			tmpRoot := stageTempQuickstartRepo(t, in.repoRoot)
			if err := os.WriteFile(filepath.Join(tmpRoot, "custom.tfvars"), []byte("service_account_id = \"root-fallback-sa\"\n"), 0o600); err != nil {
				t.Fatalf("writing temp root custom.tfvars: %v", err)
			}
			if err := os.WriteFile(filepath.Join(tmpRoot, "deploy", "terraform", "custom.tfvars"), []byte("service_account_id = \"chdir-override-sa\"\n"), 0o600); err != nil {
				t.Fatalf("writing temp deploy/terraform/custom.tfvars: %v", err)
			}
			tmpIn := in
			tmpIn.repoRoot = tmpRoot
			// Later -var-file=custom.tfvars (resolved inside -chdir=deploy/terraform first) overrides earlier -var.
			withVarThenLocalFile := strings.Replace(
				base,
				`-var="location=$BQ_LOCATION"`,
				"-var=\"location=$BQ_LOCATION\" \\\n  -var=\"service_account_id=first-sa\" \\\n  -var-file=custom.tfvars",
				1,
			)
			if probs := quickstartProblems(t, withVarThenLocalFile, tmpIn); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "must target exact GCP service account")
			}) {
				t.Fatalf("stale default GSA not rejected end-to-end with -var-file=custom.tfvars: %v", probs)
			}
			matched := strings.Replace(withVarThenLocalFile, `"`+in.tfDefaultServiceAccountID+`@`, `"chdir-override-sa@`, 1)
			if probs := quickstartProblems(t, matched, tmpIn); len(probs) != 0 {
				t.Fatalf("matching chdir-override-sa GSA rejected end-to-end: %v", probs)
			}
		})
	})

	t.Run("variant_validate_signals_prose_and_bad_assignments", func(t *testing.T) {
		// Prose and comments mentioning `-signals` without `=` must pass.
		withComment := strings.Replace(
			base,
			"# Pass -quarantine=false if otel_quarantine was not provisioned.",
			"# Pass -quarantine=false if otel_quarantine was not provisioned.\n# Leave -signals unset on Helm (all three signals run by default).",
			1,
		)
		if withComment == base {
			t.Fatal("failed to insert -signals comment note")
		}
		if probs := quickstartProblems(t, withComment, in); len(probs) != 0 {
			t.Errorf("valid -signals comment note unexpectedly rejected: %v", probs)
		}
		withProse := strings.Replace(
			base,
			"Full view validation (and the `bq query` checks below)",
			"When -signals is omitted, all three signals are checked. Full view validation (and the `bq query` checks below)",
			1,
		)
		if withProse == base {
			t.Fatal("failed to insert -signals prose note")
		}
		if probs := quickstartProblems(t, withProse, in); len(probs) != 0 {
			t.Errorf("valid -signals prose note unexpectedly rejected: %v", probs)
		}
		// Malformed explicit `-signals=` assignments in validate section must fail.
		for _, badFlag := range []string{
			"-signals=logs/traces",
			"-signals=logs:metrics",
			`-signals="traces, bad"`,
			"-signals=",
			"-signals=Traces,Logs,Metrics",
		} {
			badDoc := strings.Replace(
				base,
				"# Pass -quarantine=false if otel_quarantine was not provisioned.",
				"# Pass -quarantine=false if otel_quarantine was not provisioned.\n# Example: "+badFlag+" for testing.",
				1,
			)
			if probs := quickstartProblems(t, badDoc, in); !slices.ContainsFunc(probs, func(p string) bool {
				return strings.Contains(p, "invalid bq-otel-validate -signals=")
			}) {
				t.Errorf("malformed %s in validate section was not rejected: %v", badFlag, probs)
			}
		}
	})

	t.Run("variant_negated_helm_skip_and_signals_logs_cautions", func(t *testing.T) {
		cautioned := strings.Replace(
			base,
			"# Track A & Helm Track B (skip on standalone/Compose Track B, which is logs-only):",
			"# Track A & Helm Track B (never skip on Helm; skip only on standalone/Compose Track B):",
			1,
		)
		cautioned = strings.Replace(
			cautioned,
			"# Standalone / Docker Compose Track B (logs-only) or a logs-only auto_create sandbox: add -signals=logs (Helm always wires traces, logs, and metrics).",
			"# Add -signals=logs for these standalone / Docker Compose logs-only deployments, not Helm (Helm always wires traces, logs, and metrics).",
			1,
		)
		cautioned = strings.Replace(
			cautioned,
			"Standalone / Docker Compose Track B is logs-only — skip `/v1/traces` and the `otel_spans_dedup` query on that logs-only config.",
			"Standalone / Docker Compose Track B is logs-only — run the trace POST on Helm, but skip `/v1/traces` and the `otel_spans_dedup` query on that standalone / Docker Compose logs-only config, not Helm.",
			1,
		)
		cautioned = strings.Replace(
			cautioned,
			"go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"",
			"if [ \"$COLLECTOR_MODE\" = standalone ]; then\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\" -signals=logs\nelse\n  go run ./cmd/bq-otel-validate -project=\"$BQ_PROJECT\" -dataset=\"$BQ_DATASET\"\nfi",
			1,
		)
		cautioned = strings.Replace(
			cautioned,
			"For Helm/GKE, forward the service first (`kubectl port-forward svc/otel-collector 4318:4318`).",
			"For Helm/GKE, forward the service first (`kubectl port-forward svc/otel-collector 4318:4318`; skip the port-forward if the endpoint is already reachable). On Helm Track B, avoid skipping traces; pass -signals=logs for standalone Compose rather than Helm.",
			1,
		)
		if cautioned == base {
			t.Fatal("failed to construct negated Helm caution variant")
		}
		if probs := quickstartProblems(t, cautioned, in); len(probs) != 0 {
			t.Errorf("negated Helm cautions unexpectedly rejected: %v", probs)
		}
	})

	t.Run("variant_compose_detached_without_foreground_note", func(t *testing.T) {
		foregroundStart := setComposeUpDetachFlag(base, "")
		if !composeForegroundLineRE.MatchString(foregroundStart) {
			foregroundStart = strings.Replace(
				foregroundStart,
				"docker compose -f example/docker-compose.yml up --build\n  ```",
				"docker compose -f example/docker-compose.yml up --build\n  ```\n  `docker compose up --build` runs in the foreground; run Section 3's smoke commands in a second shell (or add `-d` to run detached).",
				1,
			)
		}
		detachedStart := composeForegroundLineRE.ReplaceAllString(setComposeUpDetachFlag(base, "-d"), "")
		detachedWithComment := appendSuffixToComposeUpLine(detachedStart, " # bring services up")
		if foregroundStart == detachedStart {
			t.Fatal("failed to construct distinct foreground and detached Docker Compose starting docs")
		}
		for _, start := range []struct {
			name string
			doc  string
		}{
			{name: "from_foreground_up", doc: foregroundStart},
			{name: "from_detached_up_d", doc: detachedStart},
			{name: "from_detached_up_d_with_up_comment", doc: detachedWithComment},
		} {
			t.Run(start.name, func(t *testing.T) {
				if probs := quickstartProblems(t, start.doc, in); len(probs) != 0 {
					t.Fatalf("starting form %s rejected: %v", start.name, probs)
				}
				for _, flag := range []string{"-d", "--detach"} {
					detached := setComposeUpDetachFlag(start.doc, flag)
					detached = composeForegroundLineRE.ReplaceAllString(detached, "")
					if probs := quickstartProblems(t, detached, in); len(probs) != 0 {
						t.Errorf("detached compose up (%s) without foreground note unexpectedly rejected: %v", flag, probs)
					}
					if flag == "-d" {
						// Prove verifyQuickstartMutations (including missing_compose_foreground_note)
						// stays green from both foreground `up` and detached `up -d` starting forms.
						verifyQuickstartMutations(t, detached, in)
					}
					// Dropping -d/--detach while still omitting the foreground note must fail.
					foregroundNoNote := setComposeUpDetachFlag(detached, "")
					if probs := quickstartProblems(t, foregroundNoNote, in); !slices.ContainsFunc(probs, func(p string) bool {
						return strings.Contains(p, "Docker Compose bullet must note that compose up runs in the foreground")
					}) {
						t.Errorf("foreground compose up without foreground note not rejected after dropping %s: %v", flag, probs)
					}
				}
				// Later commands' -d flags after `;`, `||`, or `&&` (even attached with no
				// leading whitespace) must not count as detached compose up.
				fgNoNote := composeForegroundLineRE.ReplaceAllString(setComposeUpDetachFlag(start.doc, ""), "")
				for _, suffix := range []string{"; echo -d", "|| ls -d .", "&& echo -d"} {
					trick := appendSuffixToComposeUpLine(fgNoNote, suffix)
					if trick == fgNoNote {
						t.Fatalf("failed to append %q to docker compose up line (%s)", suffix, start.name)
					}
					if probs := quickstartProblems(t, trick, in); !slices.ContainsFunc(probs, func(p string) bool {
						return strings.Contains(p, "Docker Compose bullet must note that compose up runs in the foreground")
					}) {
						t.Errorf("foreground compose up followed by %q unexpectedly treated as detached (%s): %v", suffix, start.name, probs)
					}
				}
			})
		}
	})

	// Prove that adopting all equivalent doc edits at once in quickstart.md still
	// keeps every bidirectional variant active (strictly self-inverse, zero no-op
	// guard failures) AND every negative control in verifyQuickstartMutations still
	// mutates and fires cleanly.
	t.Run("all_equivalent_edits_adopted_bidirectional_variants_stay_green", func(t *testing.T) {
		bidirectional := variants[:8]
		adopted := base
		for _, v := range bidirectional {
			if roundTrip := v.transform(v.transform(base)); roundTrip != base {
				t.Fatalf("bidirectional variant %s is not self-inverse on base quickstart.md", v.name)
			}
			adopted = v.transform(adopted)
		}
		if adopted == base {
			t.Fatal("combined equivalent edits did not change quickstart.md")
		}
		for _, p := range quickstartProblems(t, adopted, in) {
			t.Errorf("combined equivalent doc rejected: %s", p)
		}
		for _, v := range bidirectional {
			toggled := v.transform(adopted)
			if toggled == adopted {
				t.Fatalf("bidirectional variant %s became a no-op after adopting equivalent edits", v.name)
			}
			for _, p := range quickstartProblems(t, toggled, in) {
				t.Errorf("toggled bidirectional variant %s rejected: %s", v.name, p)
			}
		}
		verifyQuickstartMutations(t, adopted, in)
	})
}
