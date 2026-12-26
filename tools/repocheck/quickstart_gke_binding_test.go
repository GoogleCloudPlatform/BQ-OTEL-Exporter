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
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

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
		fatalled, msg := runWithFatalCaptureTimeout(t, 20*time.Second, func(tb testing.TB) {
			_ = validateGKEBindingFenceWithEnv(tb, holder, "sa-id", "release", "ns", "ksa", "", guideShellEnv{})
		})
		if !fatalled || !strings.Contains(msg, "exec.ErrWaitDelay") {
			t.Fatalf("fatalled=%v msg=%q, want Fatalf naming exec.ErrWaitDelay", fatalled, msg)
		}
	})
}
