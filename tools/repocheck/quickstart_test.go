// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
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
