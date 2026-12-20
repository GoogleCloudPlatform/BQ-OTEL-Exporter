// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	pgDataformNodesFile = "deploy/dataform/definitions/graph/v_graph_agent_nodes.sqlx"
	pgDataformEdgesFile = "deploy/dataform/definitions/graph/v_graph_invocation_edges.sqlx"
	pgDataformGraphFile = "deploy/dataform/definitions/graph/otel_agent_trajectory_graph.sqlx"
	pgTerraformFile     = "deploy/terraform/property_graph.tf"
	pgTerraformTestFile = "deploy/terraform/tests/property_graph.tftest.hcl"
	pgTerraformVarsFile = "deploy/terraform/variables.tf"
	pgTerraformOutsFile = "deploy/terraform/outputs.tf"
	pgDeployReadmeFile  = "deploy/README.md"
	pgGraphName         = "otel_agent_trajectory_graph"
	pgNodesViewName     = "v_graph_agent_nodes"
	pgEdgesViewName     = "v_graph_invocation_edges"
	pgNodeAlias         = "TrajectoryNode"
	pgEdgeAlias         = "InvocationEdge"
	pgNodeLabel         = "TrajectoryNode"
	pgEdgeLabel         = "InvocationEdge"
)

// pgReservedGQLLabels lists BigQuery GQL/SQL reserved words that must never be
// used as unquoted property graph labels or element aliases.
var pgReservedGQLLabels = map[string]bool{
	"ALL": true, "AND": true, "AS": true, "BY": true, "CONTAINS": true,
	"CREATE": true, "DEFAULT": true, "DESTINATION": true, "EDGE": true,
	"EXISTS": true, "FILTER": true, "FROM": true, "GRAPH": true, "GROUP": true,
	"IN": true, "IS": true, "KEY": true, "LABEL": true, "LET": true,
	"LIMIT": true, "MATCH": true, "NEXT": true, "NO": true, "NODE": true,
	"NOT": true, "NULL": true, "OR": true, "ORDER": true, "PATH": true,
	"PROPERTIES": true, "PROPERTY": true, "REFERENCES": true, "REPLACE": true,
	"RETURN": true, "SELECT": true, "SOURCE": true, "TABLE": true, "TABLES": true,
	"WHERE": true, "WITH": true,
}

type pgNodeSpec struct {
	sourceBase string
	alias      string
	keyCols    []string
	label      string
	properties []string
}

type pgEdgeSpec struct {
	sourceBase string
	alias      string
	keyCols    []string
	srcKeyCols []string
	srcRefNode string
	srcRefCols []string
	dstKeyCols []string
	dstRefNode string
	dstRefCols []string
	label      string
	properties []string
}

type pgGraphDDL struct {
	graphBase string
	nodes     []pgNodeSpec
	edges     []pgEdgeSpec
}

var (
	pgSafeIdentRE        = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)
	pgStripBlockCommRE   = regexp.MustCompile(`(?s)/\*.*?\*/`)
	pgStripLineCommRE    = regexp.MustCompile(`(?m)--[^\n]*$`)
	pgCreateGraphHeadRE  = regexp.MustCompile(`(?is)^\s*CREATE\s+OR\s+REPLACE\s+PROPERTY\s+GRAPH\s+(` + "`[^`]+`" + `|[A-Za-z0-9_.-]+)\s+`)
	pgForbiddenIfNotExRE = regexp.MustCompile(`(?i)\bCREATE\s+OR\s+REPLACE\s+PROPERTY\s+GRAPH\s+IF\s+NOT\s+EXISTS\b`)
	pgAllColsRE          = regexp.MustCompile(`(?i)\bPROPERTIES\s+ALL\s+COLUMNS\b`)
	pgNodeElemRE         = regexp.MustCompile(
		`(?is)^(` + "`[^`]+`" + `|[A-Za-z0-9_.-]+)\s+AS\s+([A-Za-z_][A-Za-z0-9_]*)\s+KEY\s*\(([^)]+)\)\s+LABEL\s+([A-Za-z_][A-Za-z0-9_]*)\s+PROPERTIES\s*\(([^)]+)\)$`,
	)
	pgEdgeElemRE = regexp.MustCompile(
		`(?is)^(` + "`[^`]+`" + `|[A-Za-z0-9_.-]+)\s+AS\s+([A-Za-z_][A-Za-z0-9_]*)\s+KEY\s*\(([^)]+)\)\s+` +
			`SOURCE\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]+)\)\s+` +
			`DESTINATION\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]+)\)\s+` +
			`LABEL\s+([A-Za-z_][A-Za-z0-9_]*)\s+PROPERTIES\s*\(([^)]+)\)$`,
	)
	pgTFResourceOrDataRE = regexp.MustCompile(`(?m)^\s*(?:resource|data)\s+"`)
	pgTFHeredocStartRE   = regexp.MustCompile(`^\s*([a-z0-9_]+)\s*=\s*<<-?([A-Za-z0-9_]+)\s*$`)
	pgStripSingleQuoteRE = regexp.MustCompile(`'(?:[^'\\]|\\.|'')*'`)
	pgGQLMatchLabelRE    = regexp.MustCompile(`[\(\[]\s*(?:[A-Za-z_][A-Za-z0-9_]*)?\s*:\s*([A-Za-z_][A-Za-z0-9_|]*)`)
	pgGQLVarBindingRE    = regexp.MustCompile(`[\(\[]\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)`)
	pgGQLPropRefRE       = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\b`)
	pgGQLQuantifierRE    = regexp.MustCompile(`->\s*\{\s*\d+\s*,\s*\d+\s*\}`)
	pgGQLMatchTrailRE    = regexp.MustCompile(`(?i)\bMATCH\s+TRAIL\b`)
	pgGQLColumnsClauseRE = regexp.MustCompile(`(?i)\bCOLUMNS\s*\(`)
	pgGQLReturnClauseRE  = regexp.MustCompile(`(?i)\bRETURN\b`)
	pgGQLLetClauseRE     = regexp.MustCompile(`(?i)\bLET\s+[A-Za-z_][A-Za-z0-9_]*\s*=`)
	pgGQLHorizAggRE      = regexp.MustCompile(`(?i)\b(SUM|AVG|MIN|MAX|COUNT|ARRAY_AGG|STRING_AGG|LOGICAL_AND|LOGICAL_OR|ANY_VALUE)\s*\(`)
	pgGraphFQNRE         = regexp.MustCompile("`[^`]+\\." + pgGraphName + "`")
)

func pgStripSQLComments(s string) string {
	s = pgStripBlockCommRE.ReplaceAllString(s, " ")
	s = pgStripLineCommRE.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

func pgBaseName(ident string) string {
	s := strings.Trim(strings.TrimSpace(ident), "`")
	if idx := strings.LastIndexByte(s, '.'); idx >= 0 {
		return s[idx+1:]
	}
	return s
}

func pgSplitCSVIdents(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		v := strings.TrimSpace(p)
		if v == "" {
			return nil, fmt.Errorf("empty column identifier in %q", raw)
		}
		if !pgSafeIdentRE.MatchString(v) {
			return nil, fmt.Errorf("invalid column identifier %q", v)
		}
		out = append(out, v)
	}
	return out, nil
}

// pgExtractParenBlock extracts the balanced (...) body starting at the '('
// immediately following kw (case-insensitive) at the current cursor in s.
func pgExtractParenBlock(s, kw string) (body, rest string, err error) {
	trimmed := strings.TrimSpace(s)
	kwRe := regexp.MustCompile(`(?i)^` + strings.ReplaceAll(regexp.QuoteMeta(kw), " ", `\s+`) + `\s*\(`)
	loc := kwRe.FindStringIndex(trimmed)
	if loc == nil {
		return "", "", fmt.Errorf("expected %s (...)", kw)
	}
	openIdx := loc[1] - 1
	depth := 0
	for i := openIdx; i < len(trimmed); i++ {
		switch trimmed[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return strings.TrimSpace(trimmed[openIdx+1 : i]), strings.TrimSpace(trimmed[i+1:]), nil
			}
		}
	}
	return "", "", fmt.Errorf("unclosed parenthesis in %s (...)", kw)
}

// pgExtractHCLSubBlock extracts the balanced {...} body of an HCL block (top-level
// or indented) matching header, ignoring braces inside double-quoted strings and
// line comments. Returns empty string if header is not present.
func pgExtractHCLSubBlock(src, header string) string {
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(header) + `\s*\{`)
	loc := re.FindStringIndex(src)
	if loc == nil {
		return ""
	}
	openIdx := loc[1] - 1
	depth := 0
	inStr := false
	esc := false
	inLineComment := false
	for i := openIdx; i < len(src); i++ {
		ch := src[i]
		if inLineComment {
			if ch == '\n' {
				inLineComment = false
			}
			continue
		}
		if inStr {
			if esc {
				esc = false
				continue
			}
			if ch == '\\' {
				esc = true
				continue
			}
			if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '#':
			inLineComment = true
		case '/':
			if i+1 < len(src) && src[i+1] == '/' {
				inLineComment = true
			}
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[openIdx+1 : i]
			}
		}
	}
	return ""
}

// pgSplitTopLevelComma splits a NODE TABLES / EDGE TABLES body on top-level commas.
func pgSplitTopLevelComma(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		parts = append(parts, tail)
	}
	return parts
}

func pgParseDDL(rawSQL string) (*pgGraphDDL, error) {
	cleaned := pgStripSQLComments(rawSQL)
	cleaned = strings.TrimRight(cleaned, "; \t\r\n")
	if pgForbiddenIfNotExRE.MatchString(cleaned) {
		return nil, fmt.Errorf("BigQuery forbids combining OR REPLACE with IF NOT EXISTS in CREATE PROPERTY GRAPH")
	}
	if pgAllColsRE.MatchString(cleaned) {
		return nil, fmt.Errorf("PROPERTIES ALL COLUMNS is forbidden; list explicit CLS-safe columns in PROPERTIES (...)")
	}
	head := pgCreateGraphHeadRE.FindStringSubmatchIndex(cleaned)
	if head == nil {
		return nil, fmt.Errorf("DDL must start with CREATE OR REPLACE PROPERTY GRAPH <name>")
	}
	graphTarget := cleaned[head[2]:head[3]]
	rest := cleaned[head[1]:]

	nodesBody, afterNodes, err := pgExtractParenBlock(rest, "NODE TABLES")
	if err != nil {
		return nil, fmt.Errorf("NODE TABLES: %w", err)
	}
	edgesBody, afterEdges, err := pgExtractParenBlock(afterNodes, "EDGE TABLES")
	if err != nil {
		return nil, fmt.Errorf("EDGE TABLES: %w", err)
	}
	if strings.TrimSpace(afterEdges) != "" {
		return nil, fmt.Errorf("unexpected trailing tokens after EDGE TABLES: %q", afterEdges)
	}

	out := &pgGraphDDL{graphBase: pgBaseName(graphTarget)}
	if out.graphBase == "SELF" {
		out.graphBase = pgGraphName
	}

	for _, item := range pgSplitTopLevelComma(nodesBody) {
		m := pgNodeElemRE.FindStringSubmatch(item)
		if m == nil {
			return nil, fmt.Errorf("invalid NODE TABLES element: %q", item)
		}
		keys, err := pgSplitCSVIdents(m[3])
		if err != nil {
			return nil, fmt.Errorf("node %s KEY: %w", m[2], err)
		}
		props, err := pgSplitCSVIdents(m[5])
		if err != nil {
			return nil, fmt.Errorf("node %s PROPERTIES: %w", m[2], err)
		}
		out.nodes = append(out.nodes, pgNodeSpec{
			sourceBase: pgBaseName(m[1]),
			alias:      m[2],
			keyCols:    keys,
			label:      m[4],
			properties: props,
		})
	}
	if len(out.nodes) == 0 {
		return nil, fmt.Errorf("NODE TABLES must declare at least one node element")
	}

	for _, item := range pgSplitTopLevelComma(edgesBody) {
		m := pgEdgeElemRE.FindStringSubmatch(item)
		if m == nil {
			return nil, fmt.Errorf("invalid EDGE TABLES element: %q", item)
		}
		keys, err := pgSplitCSVIdents(m[3])
		if err != nil {
			return nil, fmt.Errorf("edge %s KEY: %w", m[2], err)
		}
		srcKeys, err := pgSplitCSVIdents(m[4])
		if err != nil {
			return nil, fmt.Errorf("edge %s SOURCE KEY: %w", m[2], err)
		}
		srcRefCols, err := pgSplitCSVIdents(m[6])
		if err != nil {
			return nil, fmt.Errorf("edge %s SOURCE REFERENCES: %w", m[2], err)
		}
		dstKeys, err := pgSplitCSVIdents(m[7])
		if err != nil {
			return nil, fmt.Errorf("edge %s DESTINATION KEY: %w", m[2], err)
		}
		dstRefCols, err := pgSplitCSVIdents(m[9])
		if err != nil {
			return nil, fmt.Errorf("edge %s DESTINATION REFERENCES: %w", m[2], err)
		}
		props, err := pgSplitCSVIdents(m[11])
		if err != nil {
			return nil, fmt.Errorf("edge %s PROPERTIES: %w", m[2], err)
		}
		out.edges = append(out.edges, pgEdgeSpec{
			sourceBase: pgBaseName(m[1]),
			alias:      m[2],
			keyCols:    keys,
			srcKeyCols: srcKeys,
			srcRefNode: m[5],
			srcRefCols: srcRefCols,
			dstKeyCols: dstKeys,
			dstRefNode: m[8],
			dstRefCols: dstRefCols,
			label:      m[10],
			properties: props,
		})
	}
	if len(out.edges) == 0 {
		return nil, fmt.Errorf("EDGE TABLES must declare at least one edge element")
	}
	return out, nil
}

func pgExtractNamedHeredocs(text string) (map[string]string, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := map[string]string{}
	for i := 0; i < len(lines); i++ {
		m := pgTFHeredocStartRE.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		name, delim := m[1], m[2]
		closed := false
		var body []string
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) == delim {
				out[name] = strings.Join(body, "\n")
				i = j
				closed = true
				break
			}
			body = append(body, lines[j])
		}
		if !closed {
			return nil, fmt.Errorf("unterminated heredoc %q for %s", delim, name)
		}
	}
	return out, nil
}

func pgExtractTFPropertyGraphDDL(tfContent string) (string, error) {
	heredocs, err := pgExtractNamedHeredocs(tfContent)
	if err != nil {
		return "", fmt.Errorf("%s: %w", pgTerraformFile, err)
	}
	raw, ok := heredocs["property_graph_ddl"]
	if !ok {
		return "", fmt.Errorf("%s has no property_graph_ddl heredoc local", pgTerraformFile)
	}
	rendered := strings.NewReplacer(
		"${local.property_graph_fqn}", "test-project.otel_marts."+pgGraphName,
		"${local.property_graph_nodes_fqn}", "test-project.otel_marts."+pgNodesViewName,
		"${local.property_graph_edges_fqn}", "test-project.otel_marts."+pgEdgesViewName,
	).Replace(raw)
	if strings.Contains(rendered, "${") {
		return "", fmt.Errorf("%s property_graph_ddl contains unresolved Terraform interpolation:\n%s", pgTerraformFile, rendered)
	}
	return rendered, nil
}

func pgExtractTFSampleQueries(tfContent string) (map[string]string, error) {
	block := testsupport.FirstCapture(`(?s)property_graph_sample_queries\s*=\s*\{(.*?)\n  \}`, tfContent)
	if block == "" {
		return nil, fmt.Errorf("%s has no property_graph_sample_queries local map", pgTerraformFile)
	}
	heredocs, err := pgExtractNamedHeredocs(block)
	if err != nil {
		return nil, fmt.Errorf("%s property_graph_sample_queries: %w", pgTerraformFile, err)
	}
	if len(heredocs) == 0 {
		return nil, fmt.Errorf("%s property_graph_sample_queries defines no heredoc query entries", pgTerraformFile)
	}
	out := make(map[string]string, len(heredocs))
	for name, raw := range heredocs {
		q := strings.ReplaceAll(raw, "${local.property_graph_fqn}", "test-project.otel_marts."+pgGraphName)
		if strings.Contains(q, "${") {
			return nil, fmt.Errorf("%s sample query %s contains unresolved Terraform interpolation", pgTerraformFile, name)
		}
		out[name] = strings.TrimSpace(q)
	}
	return out, nil
}

func pgNormalizeSampleGQL(query string) string {
	cleaned := pgStripSQLComments(query)
	cleaned = pgGraphFQNRE.ReplaceAllString(cleaned, "`<GRAPH_FQN>`")
	cleaned = strings.TrimRight(strings.TrimSpace(cleaned), ";")
	return strings.Join(strings.Fields(cleaned), " ")
}

func pgValidateSampleGQL(label, query string, ddl *pgGraphDDL) []string {
	var p dashProblems
	cleaned := pgStripSQLComments(query)
	if !strings.Contains(cleaned, "GRAPH_TABLE") {
		p.addf("%s: sample query must use GRAPH_TABLE(...)", label)
	}
	if !strings.Contains(cleaned, pgGraphName) {
		p.addf("%s: sample query must reference %s", label, pgGraphName)
	}
	if !strings.Contains(strings.ToUpper(cleaned), "MATCH") {
		p.addf("%s: sample query must contain a MATCH clause", label)
	}
	if pgGQLQuantifierRE.MatchString(cleaned) && !pgGQLMatchTrailRE.MatchString(cleaned) {
		p.addf("%s: quantified multi-hop GQL query must use MATCH TRAIL to prevent repeated-edge traversal loops", label)
	}
	if !strings.Contains(cleaned, "TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)") {
		p.addf("%s: sample query must include a 7-day TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY) working-set predicate", label)
	}
	hasColumns := pgGQLColumnsClauseRE.MatchString(cleaned)
	hasReturn := pgGQLReturnClauseRE.MatchString(cleaned)
	hasLet := pgGQLLetClauseRE.MatchString(cleaned)
	if !hasColumns && !hasReturn {
		p.addf("%s: sample query must contain an explicit COLUMNS (...) or GQL RETURN clause", label)
	}
	if hasLet && hasColumns {
		p.addf("%s: sample query must use GQL RETURN (not SQL/PGQ COLUMNS) when computing variables with LET", label)
	}
	if hasColumns {
		if loc := pgGQLColumnsClauseRE.FindStringIndex(cleaned); loc != nil {
			colsBody, _, err := pgExtractParenBlock(cleaned[loc[0]:], "COLUMNS")
			if err != nil {
				p.addf("%s: invalid COLUMNS (...) clause: %v", label, err)
			} else if m := pgGQLHorizAggRE.FindString(colsBody); m != "" {
				p.addf("%s: horizontal aggregate %q is not allowed directly inside COLUMNS (...); compute it via LET ... RETURN instead", label, strings.TrimSpace(m))
			}
		}
	}
	if hasReturn {
		if gtLoc := regexp.MustCompile(`(?i)\bGRAPH_TABLE\s*\(`).FindStringIndex(cleaned); gtLoc == nil {
			p.addf("%s: missing GRAPH_TABLE (...) block for RETURN validation", label)
		} else if graphBody, _, err := pgExtractParenBlock(cleaned[gtLoc[0]:], "GRAPH_TABLE"); err != nil {
			p.addf("%s: invalid GRAPH_TABLE (...) block: %v", label, err)
		} else if loc := pgGQLReturnClauseRE.FindStringIndex(graphBody); loc != nil {
			returnBody := graphBody[loc[1]:]
			if m := pgGQLHorizAggRE.FindString(returnBody); m != "" {
				p.addf("%s: horizontal aggregate %q is not allowed directly inside RETURN; compute it via LET before RETURN instead", label, strings.TrimSpace(m))
			}
		}
	}
	for _, prot := range dfxProtected {
		if regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(prot) + `\b`).MatchString(cleaned) {
			p.addf("%s: sample query references CLS-protected column %s", label, prot)
		}
	}

	labelProps := map[string]map[string]bool{}
	for _, n := range ddl.nodes {
		labelProps[n.label] = dashSet(n.properties)
	}
	for _, e := range ddl.edges {
		labelProps[e.label] = dashSet(e.properties)
	}

	noStrings := pgStripSingleQuoteRE.ReplaceAllString(cleaned, "''")
	for _, m := range pgGQLMatchLabelRE.FindAllStringSubmatch(noStrings, -1) {
		for _, lbl := range strings.Split(m[1], "|") {
			lbl = strings.TrimSpace(lbl)
			if lbl == "" {
				continue
			}
			if _, ok := labelProps[lbl]; !ok {
				p.addf("%s: sample query references undeclared graph label %q", label, lbl)
			}
		}
	}

	varToLabel := map[string]string{}
	for _, m := range pgGQLVarBindingRE.FindAllStringSubmatch(noStrings, -1) {
		varToLabel[m[1]] = m[2]
	}
	for _, m := range pgGQLPropRefRE.FindAllStringSubmatch(noStrings, -1) {
		vName, prop := m[1], m[2]
		lbl, bound := varToLabel[vName]
		if !bound {
			continue
		}
		allowed := labelProps[lbl]
		if allowed != nil && !allowed[prop] {
			p.addf("%s: sample query references undeclared property %s.%s on label %s", label, vName, prop, lbl)
		}
	}
	return p
}

func pgValidateGraphViewColumns(files dashFileSet, actionName string, trajCols []string) ([]string, []string) {
	pkg := dfxLoad(files)
	a := pkg.byName[actionName]
	if a == nil {
		return nil, []string{fmt.Sprintf("%s is missing from Dataform package", actionName)}
	}
	run, err := dfxRender(a, true)
	if err != nil {
		return nil, []string{fmt.Sprintf("%s: render failed: %v", actionName, err)}
	}
	q, err := dashParseSQL(run.body)
	if err != nil {
		return nil, []string{fmt.Sprintf("%s: parse SQL failed: %v", actionName, err)}
	}
	var p dashProblems
	p = append(p, dfxCheckProtected(a, run, q)...)
	tables := map[string][]string{"ref." + dfxTraj: trajCols}
	for _, msg := range dfxResolve(q, tables) {
		p.addf("%s: %s", actionName, msg)
	}
	cols, err := q.columns(0)
	if err != nil {
		p.addf("%s: columns: %v", actionName, err)
	}
	return cols, p
}

func pgValidateDDLAgainstViews(label string, ddl *pgGraphDDL, nodeCols, edgeCols []string) []string {
	var p dashProblems
	if ddl.graphBase != pgGraphName {
		p.addf("%s: graph name is %q, want %q", label, ddl.graphBase, pgGraphName)
	}
	nodeColSet := dashSet(nodeCols)
	edgeColSet := dashSet(edgeCols)
	protSet := dashSet(dfxProtected)

	nodeKeyByAlias := map[string][]string{}
	for _, n := range ddl.nodes {
		if n.sourceBase != pgNodesViewName {
			p.addf("%s: node %s reads %q, want %q", label, n.alias, n.sourceBase, pgNodesViewName)
		}
		if !pgSafeIdentRE.MatchString(n.alias) || pgReservedGQLLabels[strings.ToUpper(n.alias)] {
			p.addf("%s: node alias %q is invalid or a reserved GQL keyword", label, n.alias)
		}
		if !pgSafeIdentRE.MatchString(n.label) || pgReservedGQLLabels[strings.ToUpper(n.label)] {
			p.addf("%s: node label %q is invalid or a reserved GQL keyword", label, n.label)
		}
		nodeKeyByAlias[n.alias] = n.keyCols
		if !slices.Equal(n.keyCols, []string{"node_id"}) {
			p.addf("%s: node %s KEY is (%s), want (node_id)", label, n.alias, strings.Join(n.keyCols, ", "))
		}
		for _, c := range n.keyCols {
			if !nodeColSet[c] {
				p.addf("%s: node %s KEY column %q is not projected by %s", label, n.alias, c, pgNodesViewName)
			}
		}
		if !slices.Contains(n.properties, "trace_id") {
			p.addf("%s: node %s PROPERTIES must expose trace_id for trace-scoped TrajectoryNode isolation", label, n.alias)
		}
		for _, c := range n.properties {
			if protSet[c] {
				p.addf("%s: node %s exposes CLS-protected column %q", label, n.alias, c)
			}
			if !nodeColSet[c] {
				p.addf("%s: node %s property %q is not projected by %s", label, n.alias, c, pgNodesViewName)
			}
		}
	}

	referencedAliases := map[string]bool{}
	for _, e := range ddl.edges {
		if e.sourceBase != pgEdgesViewName {
			p.addf("%s: edge %s reads %q, want %q", label, e.alias, e.sourceBase, pgEdgesViewName)
		}
		if !pgSafeIdentRE.MatchString(e.alias) || pgReservedGQLLabels[strings.ToUpper(e.alias)] {
			p.addf("%s: edge alias %q is invalid or a reserved GQL keyword", label, e.alias)
		}
		if !pgSafeIdentRE.MatchString(e.label) || pgReservedGQLLabels[strings.ToUpper(e.label)] {
			p.addf("%s: edge label %q is invalid or a reserved GQL keyword", label, e.label)
		}
		if !slices.Equal(e.keyCols, []string{"edge_id"}) {
			p.addf("%s: edge %s KEY is (%s), want (edge_id)", label, e.alias, strings.Join(e.keyCols, ", "))
		}
		if !slices.Equal(e.srcKeyCols, []string{"source_node_id"}) {
			p.addf("%s: edge %s SOURCE KEY is (%s), want (source_node_id)", label, e.alias, strings.Join(e.srcKeyCols, ", "))
		}
		if !slices.Equal(e.dstKeyCols, []string{"destination_node_id"}) {
			p.addf("%s: edge %s DESTINATION KEY is (%s), want (destination_node_id)", label, e.alias, strings.Join(e.dstKeyCols, ", "))
		}
		for _, c := range slices.Concat(e.keyCols, e.srcKeyCols, e.dstKeyCols) {
			if !edgeColSet[c] {
				p.addf("%s: edge %s key column %q is not projected by %s", label, e.alias, c, pgEdgesViewName)
			}
		}
		if wantKey, ok := nodeKeyByAlias[e.srcRefNode]; !ok {
			p.addf("%s: edge %s SOURCE REFERENCES unknown node alias %q", label, e.alias, e.srcRefNode)
		} else {
			referencedAliases[e.srcRefNode] = true
			if e.srcRefNode != pgNodeAlias {
				p.addf("%s: edge %s SOURCE REFERENCES %q, want %q", label, e.alias, e.srcRefNode, pgNodeAlias)
			}
			if !slices.Equal(e.srcRefCols, wantKey) {
				p.addf("%s: edge %s SOURCE REFERENCES %s (%v) does not match node KEY (%v)", label, e.alias, e.srcRefNode, e.srcRefCols, wantKey)
			}
			if !slices.Equal(e.srcRefCols, []string{"node_id"}) {
				p.addf("%s: edge %s SOURCE REFERENCES (%s), want (node_id)", label, e.alias, strings.Join(e.srcRefCols, ", "))
			}
		}
		if wantKey, ok := nodeKeyByAlias[e.dstRefNode]; !ok {
			p.addf("%s: edge %s DESTINATION REFERENCES unknown node alias %q", label, e.alias, e.dstRefNode)
		} else {
			referencedAliases[e.dstRefNode] = true
			if e.dstRefNode != pgNodeAlias {
				p.addf("%s: edge %s DESTINATION REFERENCES %q, want %q", label, e.alias, e.dstRefNode, pgNodeAlias)
			}
			if !slices.Equal(e.dstRefCols, wantKey) {
				p.addf("%s: edge %s DESTINATION REFERENCES %s (%v) does not match node KEY (%v)", label, e.alias, e.dstRefNode, e.dstRefCols, wantKey)
			}
			if !slices.Equal(e.dstRefCols, []string{"node_id"}) {
				p.addf("%s: edge %s DESTINATION REFERENCES (%s), want (node_id)", label, e.alias, strings.Join(e.dstRefCols, ", "))
			}
		}
		for _, c := range e.properties {
			if protSet[c] {
				p.addf("%s: edge %s exposes CLS-protected column %q", label, e.alias, c)
			}
			if !edgeColSet[c] {
				p.addf("%s: edge %s property %q is not projected by %s", label, e.alias, c, pgEdgesViewName)
			}
		}
	}
	for alias := range nodeKeyByAlias {
		if !referencedAliases[alias] {
			p.addf("%s: node alias %q is isolated (not referenced by any edge)", label, alias)
		}
	}
	return p
}

func pgCompareDDLParity(dfDDL, tfDDL *pgGraphDDL) []string {
	var p dashProblems
	if dfDDL.graphBase != tfDDL.graphBase {
		p.addf("Dataform/Terraform graph name mismatch: Dataform=%q Terraform=%q", dfDDL.graphBase, tfDDL.graphBase)
	}
	if len(dfDDL.nodes) != len(tfDDL.nodes) {
		p.addf("Dataform/Terraform NODE TABLES count mismatch: Dataform=%d Terraform=%d", len(dfDDL.nodes), len(tfDDL.nodes))
	} else {
		for i := range dfDDL.nodes {
			dn, tn := dfDDL.nodes[i], tfDDL.nodes[i]
			if dn.sourceBase != tn.sourceBase || dn.alias != tn.alias || dn.label != tn.label ||
				!slices.Equal(dn.keyCols, tn.keyCols) || !slices.Equal(dn.properties, tn.properties) {
				p.addf("Dataform/Terraform NODE TABLES[%d] mismatch:\n  Dataform:  %+v\n  Terraform: %+v", i, dn, tn)
			}
		}
	}
	if len(dfDDL.edges) != len(tfDDL.edges) {
		p.addf("Dataform/Terraform EDGE TABLES count mismatch: Dataform=%d Terraform=%d", len(dfDDL.edges), len(tfDDL.edges))
	} else {
		for i := range dfDDL.edges {
			de, te := dfDDL.edges[i], tfDDL.edges[i]
			if de.sourceBase != te.sourceBase || de.alias != te.alias || de.label != te.label ||
				!slices.Equal(de.keyCols, te.keyCols) ||
				!slices.Equal(de.srcKeyCols, te.srcKeyCols) || de.srcRefNode != te.srcRefNode || !slices.Equal(de.srcRefCols, te.srcRefCols) ||
				!slices.Equal(de.dstKeyCols, te.dstKeyCols) || de.dstRefNode != te.dstRefNode || !slices.Equal(de.dstRefCols, te.dstRefCols) ||
				!slices.Equal(de.properties, te.properties) {
				p.addf("Dataform/Terraform EDGE TABLES[%d] mismatch:\n  Dataform:  %+v\n  Terraform: %+v", i, de, te)
			}
		}
	}
	return p
}

func pgValidateAll(files dashFileSet) []string {
	var p dashProblems
	trajCols, err := dfxMartColumns(files, dfxTraj)
	if err != nil {
		return []string{fmt.Sprintf("m_gen_ai_agent_trajectory columns: %v", err)}
	}
	nodeCols, nodeProbs := pgValidateGraphViewColumns(files, pgNodesViewName, trajCols)
	p = append(p, nodeProbs...)
	edgeCols, edgeProbs := pgValidateGraphViewColumns(files, pgEdgesViewName, trajCols)
	p = append(p, edgeProbs...)
	p = append(p, pgValidateGraphViewSemantics(files)...)

	// Dataform graph operations DDL.
	pkg := dfxLoad(files)
	graphAction := pkg.byName[pgGraphName]
	var dfDDL *pgGraphDDL
	if graphAction == nil {
		p.addf("%s is missing from Dataform package", pgGraphName)
	} else {
		if !graphAction.cfg.hasOutput {
			p.addf("%s: operations config must set hasOutput: true so ${self()} compiles in Dataform core 3", pgGraphName)
		}
		run, err := dfxRender(graphAction, true)
		if err != nil {
			p.addf("%s: render failed: %v", pgGraphName, err)
		} else {
			if parsed, err := pgParseDDL(run.body); err != nil {
				p.addf("Dataform %s DDL: %v", pgGraphName, err)
			} else {
				dfDDL = parsed
				p = append(p, pgValidateDDLAgainstViews("Dataform "+pgGraphName, dfDDL, nodeCols, edgeCols)...)
			}
		}
	}

	// Terraform property_graph.tf, variables.tf, outputs.tf, tests/property_graph.tftest.hcl.
	tfVars := files[pgTerraformVarsFile]
	for _, spec := range []struct{ name, typ, def string }{
		{"enable_property_graph_ddl", "bool", "false"},
		{"property_graph_marts_dataset_id", "string", `"otel_marts"`},
	} {
		blk := testsupport.TerraformBlock(tfVars, `variable "`+spec.name+`"`)
		if blk == "" {
			p.addf("%s declares no variable %q", pgTerraformVarsFile, spec.name)
			continue
		}
		if got := testsupport.TerraformAttribute(blk, "type"); got != spec.typ {
			p.addf("%s variable %s has type %q, want %q", pgTerraformVarsFile, spec.name, got, spec.typ)
		}
		if got := testsupport.TerraformAttribute(blk, "default"); got != spec.def {
			p.addf("%s variable %s has default %q, want %q", pgTerraformVarsFile, spec.name, got, spec.def)
		}
		if got := testsupport.TerraformAttribute(blk, "nullable"); got != "false" {
			p.addf("%s variable %s has nullable %q, want \"false\"", pgTerraformVarsFile, spec.name, got)
		}
	}

	tfGraph, ok := files[pgTerraformFile]
	var tfDDL *pgGraphDDL
	var tfSampleQueries map[string]string
	if !ok {
		p.addf("%s is missing", pgTerraformFile)
	} else {
		if pgTFResourceOrDataRE.MatchString(tfGraph) {
			p.addf("%s must declare only locals (zero resource/data blocks) so enable_property_graph_ddl = false produces zero plan diff", pgTerraformFile)
		}
		if renderedDDL, err := pgExtractTFPropertyGraphDDL(tfGraph); err != nil {
			p.addf("%v", err)
		} else if parsed, err := pgParseDDL(renderedDDL); err != nil {
			p.addf("Terraform %s DDL: %v", pgTerraformFile, err)
		} else {
			tfDDL = parsed
			p = append(p, pgValidateDDLAgainstViews("Terraform "+pgTerraformFile, tfDDL, nodeCols, edgeCols)...)
			if dfDDL != nil {
				p = append(p, pgCompareDDLParity(dfDDL, tfDDL)...)
			}
			queries, err := pgExtractTFSampleQueries(tfGraph)
			if err != nil {
				p.addf("%v", err)
			} else {
				tfSampleQueries = queries
				hasMultiHop := false
				for _, qName := range dashSortedKeys(queries) {
					qText := queries[qName]
					p = append(p, pgValidateSampleGQL("Terraform sample query "+qName, qText, tfDDL)...)
					if pgGQLQuantifierRE.MatchString(qText) {
						hasMultiHop = true
					}
				}
				if !hasMultiHop {
					p.addf("%s: property_graph_sample_queries must include at least one multi-hop quantifier query (e.g. ->{1,5})", pgTerraformFile)
				}
			}
		}
	}

	tfOuts := files[pgTerraformOutsFile]
	for _, outSpec := range []struct{ name, localName string }{
		{"property_graph_ddl", "local.property_graph_ddl"},
		{"property_graph_sample_queries", "local.property_graph_sample_queries"},
	} {
		blk := testsupport.TerraformBlock(tfOuts, `output "`+outSpec.name+`"`)
		if blk == "" {
			p.addf("%s declares no output %q", pgTerraformOutsFile, outSpec.name)
			continue
		}
		wantExpr := "var.enable_property_graph_ddl ? " + outSpec.localName + " : null"
		if !strings.Contains(blk, wantExpr) {
			p.addf("%s output %s must be gated with %q", pgTerraformOutsFile, outSpec.name, wantExpr)
		}
	}

	tfTest, ok := files[pgTerraformTestFile]
	if !ok {
		p.addf("%s is missing", pgTerraformTestFile)
	} else {
		if runIdx := strings.Index(tfTest, `run "`); runIdx >= 0 {
			if topVarsBlk := pgExtractHCLSubBlock(tfTest[:runIdx], "variables"); strings.Contains(topVarsBlk, "enable_property_graph_ddl") {
				p.addf(`%s top-level variables block must omit enable_property_graph_ddl so run "property_graph_default_off" exercises the variable default`, pgTerraformTestFile)
			}
		}
		defaultOffBlk := testsupport.TerraformBlock(tfTest, `run "property_graph_default_off"`)
		if defaultOffBlk == "" {
			p.addf(`%s missing run "property_graph_default_off"`, pgTerraformTestFile)
		} else if defaultOffVars := pgExtractHCLSubBlock(defaultOffBlk, "variables"); strings.Contains(defaultOffVars, "enable_property_graph_ddl") {
			p.addf(`%s run "property_graph_default_off" must omit enable_property_graph_ddl from variables so it exercises the variable default`, pgTerraformTestFile)
		}
		for _, needle := range []string{
			`mock_provider "google"`,
			`run "property_graph_default_off"`,
			"enable_property_graph_ddl = true",
			"output.property_graph_ddl == null",
			"output.property_graph_sample_queries == null",
			"CREATE OR REPLACE PROPERTY GRAPH",
			pgGraphName,
			"GRAPH_TABLE",
			"ancestor_agent",
			"distinct_failing_calls",
			"expect_failures = [var.property_graph_marts_dataset_id]",
		} {
			if !strings.Contains(tfTest, needle) {
				p.addf("%s does not cover %q", pgTerraformTestFile, needle)
			}
		}
	}

	// Docs checks: deploy/README.md + deploy/dataform/README.md sample GQL queries.
	deployReadme := files[pgDeployReadmeFile]
	for _, needle := range []string{
		"enable_property_graph_ddl",
		"property_graph_marts_dataset_id",
		"property_graph_ddl",
		"property_graph_sample_queries",
		pgGraphName,
		"GRAPH_TABLE",
		"normalized_spans",
	} {
		if !strings.Contains(deployReadme, needle) {
			p.addf("%s does not document %q", pgDeployReadmeFile, needle)
		}
	}
	if strings.Contains(strings.ToLower(deployReadme), "partition-bounded") {
		p.addf("%s must not claim outer GRAPH_TABLE predicates are partition-bounded (they narrow the traversal working set without pushing down below GROUP BY / QUALIFY)", pgDeployReadmeFile)
	}

	dfReadme := files[dfxDoc]
	if strings.Contains(strings.ToLower(dfReadme), "partition-bounded") {
		p.addf("%s must not claim outer GRAPH_TABLE predicates are partition-bounded (they narrow the traversal working set without pushing down below GROUP BY / QUALIFY)", dfxDoc)
	}
	if tfDDL != nil && dfReadme != "" {
		tfNormToName := map[string]string{}
		for name, qText := range tfSampleQueries {
			tfNormToName[pgNormalizeSampleGQL(qText)] = name
		}
		sqlBlockRE := regexp.MustCompile("(?s)```sql\n(.*?)\n```")
		foundDFGraphQueries := map[string]bool{}
		for i, m := range sqlBlockRE.FindAllStringSubmatch(dfReadme, -1) {
			if !strings.Contains(m[1], "GRAPH_TABLE") {
				continue
			}
			p = append(p, pgValidateSampleGQL(fmt.Sprintf("%s sql block #%d", dfxDoc, i+1), m[1], tfDDL)...)
			norm := pgNormalizeSampleGQL(m[1])
			if name, ok := tfNormToName[norm]; ok {
				foundDFGraphQueries[name] = true
			} else if len(tfNormToName) > 0 {
				p.addf("%s sql block #%d drifted from %s property_graph_sample_queries (must keep exact GQL query parity)", dfxDoc, i+1, pgTerraformFile)
			}
		}
		if len(foundDFGraphQueries) == 0 {
			p.addf("%s has no sample GRAPH_TABLE(...) GQL query block", dfxDoc)
		}
		for _, name := range slices.Sorted(maps.Keys(tfSampleQueries)) {
			if !foundDFGraphQueries[name] {
				p.addf("%s is missing sample GRAPH_TABLE(...) GQL query %q exported by %s property_graph_sample_queries", dfxDoc, name, pgTerraformFile)
			}
		}
	}

	return p
}

// pgValidateGraphViewSemantics verifies trace-scoped TrajectoryNode grouping,
// injective TO_JSON_STRING array keys, non-null trace_id/span_id guards,
// QUALIFY ROW_NUMBER() deduplication, and cross-service W3C delegation joins.
func pgValidateGraphViewSemantics(files dashFileSet) []string {
	var p dashProblems
	nodesSQL := pgStripSQLComments(files[pgDataformNodesFile])
	edgesSQL := pgStripSQLComments(files[pgDataformEdgesFile])

	if nodesSQL != "" {
		if strings.Count(nodesSQL, "GROUP BY trace_id, service_name, node_name") != 2 {
			p.addf("%s must GROUP BY trace_id, service_name, node_name in both agent_nodes and tool_nodes to prevent cross-trace path fabrication", pgDataformNodesFile)
		}
		for _, needle := range []string{
			`CONCAT('agent:', TO_JSON_STRING([trace_id, service_name, node_name])) AS node_id`,
			`CONCAT('tool:', TO_JSON_STRING([trace_id, service_name, node_name])) AS node_id`,
			`NULLIF(TRIM(agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)]), '')`,
			`NULLIF(TRIM(nearest_agent_name), '')`,
			`NULLIF(TRIM(gen_ai_agent_name), '')`,
			`MAX(NULLIF(TRIM(agent_id), '')) AS agent_id`,
			`MAX(NULLIF(TRIM(agent_version), '')) AS agent_version`,
			`NULLIF(TRIM(error_type), '') AS error_type`,
			`trace_id IS NOT NULL`,
			`TRIM(trace_id) != ''`,
			`span_id IS NOT NULL`,
			`TRIM(span_id) != ''`,
			`QUALIFY ROW_NUMBER() OVER (`,
			`resolved_agent_name IS NULL ASC`,
			`resolved_agent_name ASC`,
			`resolved_tool_name IS NULL ASC`,
			`resolved_tool_name ASC`,
			`parent_span_id IS NULL ASC`,
			`parent_span_id ASC`,
		} {
			if !strings.Contains(nodesSQL, needle) {
				p.addf("%s missing required trace-scoped/injective/dedup clause %q", pgDataformNodesFile, needle)
			}
		}
		p = append(p, pgValidateAgentPrecedence(pgDataformNodesFile, nodesSQL)...)
	}

	if edgesSQL != "" {
		for _, needle := range []string{
			`CONCAT('tool:', TO_JSON_STRING([trace_id, service_name, span_id])) AS edge_id`,
			`CONCAT('agent:', TO_JSON_STRING([trace_id, service_name, resolved_agent_name])) AS source_node_id`,
			`CONCAT('tool:', TO_JSON_STRING([trace_id, service_name, resolved_tool_name])) AS destination_node_id`,
			`CONCAT('delegation:', TO_JSON_STRING([child.trace_id, child.service_name, child.span_id])) AS edge_id`,
			`CONCAT('agent:', TO_JSON_STRING([parent.trace_id, parent.service_name, parent.resolved_agent_name])) AS source_node_id`,
			`CONCAT('agent:', TO_JSON_STRING([child.trace_id, child.service_name, child.resolved_agent_name])) AS destination_node_id`,
			`NULLIF(TRIM(agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)]), '')`,
			`NULLIF(TRIM(nearest_agent_name), '')`,
			`NULLIF(TRIM(gen_ai_agent_name), '')`,
			`NULLIF(TRIM(error_type), '') AS error_type`,
			`trace_id IS NOT NULL`,
			`TRIM(trace_id) != ''`,
			`span_id IS NOT NULL`,
			`TRIM(span_id) != ''`,
			`child.parent_span_id != child.span_id`,
			`parent.service_name != child.service_name`,
			`OR parent.resolved_agent_name != child.resolved_agent_name`,
			`resolved_agent_name IS NULL ASC`,
			`resolved_agent_name ASC`,
			`resolved_tool_name IS NULL ASC`,
			`resolved_tool_name ASC`,
			`parent_span_id IS NULL ASC`,
			`parent_span_id ASC`,
			`parent.service_name ASC`,
			`parent.resolved_agent_name ASC`,
			`parent.span_id ASC`,
		} {
			if !strings.Contains(edgesSQL, needle) {
				p.addf("%s missing required trace-scoped/injective/dedup/cross-service clause %q", pgDataformEdgesFile, needle)
			}
		}
		if strings.Count(edgesSQL, "QUALIFY ROW_NUMBER() OVER (") < 2 {
			p.addf("%s must deduplicate both base_spans and agent_delegation_edges via QUALIFY ROW_NUMBER() OVER (...)", pgDataformEdgesFile)
		}
		if strings.Contains(edgesSQL, "raw_service_name") {
			p.addf("%s must join delegation parents on (trace_id, span_id = parent_span_id) without restricting to raw_service_name so cross-service W3C trace delegations work", pgDataformEdgesFile)
		}
		p = append(p, pgValidateAgentPrecedence(pgDataformEdgesFile, edgesSQL)...)
	}
	return p
}

// pgValidateAgentPrecedence ensures resolved_agent_name prioritizes trajectory
// attribution (agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)] then nearest_agent_name)
// ahead of raw gen_ai_agent_name (which falls back to service_name in v_gen_ai_spans).
func pgValidateAgentPrecedence(file, sql string) []string {
	idxPath := strings.Index(sql, "agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)]")
	idxNearest := strings.Index(sql, "NULLIF(TRIM(nearest_agent_name), '')")
	idxRaw := strings.Index(sql, "NULLIF(TRIM(gen_ai_agent_name), '')")
	if idxPath < 0 || idxNearest < 0 || idxRaw < 0 {
		return nil // missing-needle errors already reported by caller
	}
	if idxPath >= idxNearest || idxNearest >= idxRaw {
		return []string{fmt.Sprintf(
			"%s must resolve agent_path and nearest_agent_name ahead of gen_ai_agent_name so service_name fallback does not shadow owning agents",
			file,
		)}
	}
	return nil
}

func pgLoadFiles(t *testing.T) dashFileSet {
	t.Helper()
	files := dashLoadFileSet(t)
	root := testsupport.RepoRoot(t)
	for _, rel := range []string{pgTerraformFile, pgTerraformTestFile, pgDeployReadmeFile} {
		if _, ok := files[rel]; !ok {
			if raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
				files[rel] = string(raw)
			}
		}
	}
	return files
}

func TestPropertyGraphExtractParenBlockMultiWordKeywords(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		kw       string
		wantBody string
		wantRest string
	}{
		{
			name:     "node_tables_multiline_whitespace",
			input:    "NODE\n   TABLES\t (v_graph_agent_nodes AS TrajectoryNode) EDGE TABLES (x)",
			kw:       "NODE TABLES",
			wantBody: "v_graph_agent_nodes AS TrajectoryNode",
			wantRest: "EDGE TABLES (x)",
		},
		{
			name:     "source_key_newline_between_words",
			input:    "SOURCE\n  KEY (source_node_id) REFERENCES TrajectoryNode (node_id)",
			kw:       "SOURCE KEY",
			wantBody: "source_node_id",
			wantRest: "REFERENCES TrajectoryNode (node_id)",
		},
		{
			name:     "destination_key_multiple_spaces",
			input:    "DESTINATION   KEY   (destination_node_id) LABEL InvocationEdge",
			kw:       "DESTINATION KEY",
			wantBody: "destination_node_id",
			wantRest: "LABEL InvocationEdge",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, rest, err := pgExtractParenBlock(tc.input, tc.kw)
			if err != nil {
				t.Fatalf("pgExtractParenBlock(%q, %q) unexpected error: %v", tc.input, tc.kw, err)
			}
			if body != tc.wantBody || rest != tc.wantRest {
				t.Errorf("pgExtractParenBlock() = (%q, %q), want (%q, %q)", body, rest, tc.wantBody, tc.wantRest)
			}
		})
	}
}

func TestPropertyGraphConformance(t *testing.T) {
	files := pgLoadFiles(t)
	for _, prob := range pgValidateAll(files) {
		t.Error(prob)
	}
}

func TestPropertyGraphConformanceDetectsRegressions(t *testing.T) {
	base := pgLoadFiles(t)
	if baseProbs := pgValidateAll(base); len(baseProbs) != 0 {
		t.Fatalf("unchanged repository already has property graph problems:\n  %s", strings.Join(baseProbs, "\n  "))
	}

	cases := []struct {
		name string
		file string
		edit func(string) string
		want string
	}{
		{
			name: "dataform_ddl_unknown_property",
			file: pgDataformGraphFile,
			edit: func(s string) string { return strings.Replace(s, "last_seen_time", "nonexistent_prop", 1) },
			want: "not projected by",
		},
		{
			name: "dataform_ddl_missing_trace_id_property",
			file: pgDataformGraphFile,
			edit: func(s string) string { return strings.Replace(s, "        trace_id,\n", "", 1) },
			want: "PROPERTIES must expose trace_id",
		},
		{
			name: "dataform_ddl_broken_node_reference",
			file: pgDataformGraphFile,
			edit: func(s string) string {
				return strings.Replace(s, "REFERENCES TrajectoryNode (node_id)", "REFERENCES MissingNode (node_id)", 1)
			},
			want: `SOURCE REFERENCES unknown node alias "MissingNode"`,
		},
		{
			name: "dataform_ddl_properties_all_columns_forbidden",
			file: pgDataformGraphFile,
			edit: func(s string) string {
				return strings.Replace(s, "LABEL TrajectoryNode\n      PROPERTIES (", "LABEL TrajectoryNode\n      PROPERTIES ALL COLUMNS -- (", 1)
			},
			want: "PROPERTIES ALL COLUMNS is forbidden",
		},
		{
			name: "terraform_dataform_parity_drift",
			file: pgTerraformFile,
			edit: func(s string) string {
				return strings.Replace(s, "            first_seen_time,\n            last_seen_time\n", "            first_seen_time\n", 1)
			},
			want: "Dataform/Terraform NODE TABLES[0] mismatch",
		},
		{
			name: "terraform_adds_resource_block",
			file: pgTerraformFile,
			edit: func(s string) string { return s + "\nresource \"null_resource\" \"bad\" {}\n" },
			want: "must declare only locals",
		},
		{
			name: "terraform_default_enabled_rejected",
			file: pgTerraformVarsFile,
			edit: func(s string) string {
				blk := testsupport.TerraformBlock(s, `variable "enable_property_graph_ddl"`)
				return strings.Replace(s, blk, strings.Replace(blk, "default     = false", "default     = true", 1), 1)
			},
			want: `variable enable_property_graph_ddl has default "true", want "false"`,
		},
		{
			name: "terraform_output_missing_null_gate",
			file: pgTerraformOutsFile,
			edit: func(s string) string {
				return strings.Replace(s, "var.enable_property_graph_ddl ? local.property_graph_ddl : null", "local.property_graph_ddl", 1)
			},
			want: "output property_graph_ddl must be gated",
		},
		{
			name: "sample_gql_undeclared_label",
			file: pgTerraformFile,
			edit: func(s string) string {
				return strings.Replace(s, ":TrajectoryNode", ":GhostNode", 1)
			},
			want: `undeclared graph label "GhostNode"`,
		},
		{
			name: "sample_gql_anonymous_node_label",
			file: pgTerraformFile,
			edit: func(s string) string {
				return strings.Replace(s, "(src:TrajectoryNode)", "(:BogusLabel)", 1)
			},
			want: `undeclared graph label "BogusLabel"`,
		},
		{
			name: "sample_gql_anonymous_edge_label",
			file: pgTerraformFile,
			edit: func(s string) string {
				return strings.Replace(s, "[call:InvocationEdge", "[:BOGUS_EDGE", 1)
			},
			want: `undeclared graph label "BOGUS_EDGE"`,
		},
		{
			name: "quantified_sample_gql_missing_match_trail",
			file: pgTerraformFile,
			edit: func(s string) string {
				return strings.Replace(s, "MATCH TRAIL ", "MATCH ", 1)
			},
			want: "must use MATCH TRAIL",
		},
		{
			name: "sample_gql_drops_working_set_time_predicate",
			file: pgTerraformFile,
			edit: func(s string) string {
				return strings.Replace(s, "          AND src.first_seen_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)\n", "", 1)
			},
			want: "must include a 7-day TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY) working-set predicate",
		},
		{
			name: "dataform_readme_claims_partition_bounded",
			file: dfxDoc,
			edit: func(s string) string {
				return strings.Replace(s, "narrow the `GRAPH_TABLE` traversal working set", "keep scans partition-bounded", 1)
			},
			want: "must not claim outer GRAPH_TABLE predicates are partition-bounded",
		},
		{
			name: "deploy_readme_claims_partition_bounded",
			file: pgDeployReadmeFile,
			edit: func(s string) string {
				return strings.Replace(s, "narrow the `GRAPH_TABLE` traversal working set", "keep scans partition-bounded", 1)
			},
			want: "must not claim outer GRAPH_TABLE predicates are partition-bounded",
		},
		{
			name: "node_view_drops_trace_id_group_by",
			file: pgDataformNodesFile,
			edit: func(s string) string {
				return strings.Replace(s, "GROUP BY trace_id, service_name, node_name", "GROUP BY service_name, node_name", 1)
			},
			want: "must GROUP BY trace_id, service_name, node_name",
		},
		{
			name: "node_view_drops_injective_json_key",
			file: pgDataformNodesFile,
			edit: func(s string) string {
				return strings.Replace(s, "CONCAT('agent:', TO_JSON_STRING([trace_id, service_name, node_name]))", "CONCAT('agent:', trace_id, ':', service_name, ':', node_name)", 1)
			},
			want: "missing required trace-scoped/injective/dedup clause",
		},
		{
			name: "edge_view_drops_qualify_dedup",
			file: pgDataformEdgesFile,
			edit: func(s string) string {
				return strings.Replace(s, "    QUALIFY ROW_NUMBER() OVER (\n      PARTITION BY child.trace_id, child.service_name, child.span_id\n      ORDER BY\n        CASE WHEN parent.service_name = child.service_name THEN 0 ELSE 1 END,\n        parent.start_time DESC,\n        parent.service_name ASC,\n        parent.resolved_agent_name ASC,\n        parent.span_id ASC\n    ) = 1", "", 1)
			},
			want: "must deduplicate both base_spans and agent_delegation_edges",
		},
		{
			name: "edge_view_drops_cross_service_delegation",
			file: pgDataformEdgesFile,
			edit: func(s string) string {
				return strings.Replace(s, "parent.service_name != child.service_name\n        OR parent.resolved_agent_name != child.resolved_agent_name", "parent.resolved_agent_name != child.resolved_agent_name", 1)
			},
			want: `missing required trace-scoped/injective/dedup/cross-service clause "parent.service_name != child.service_name"`,
		},
		{
			name: "readme_sample_gql_drift_from_terraform",
			file: dfxDoc,
			edit: func(s string) string {
				return strings.Replace(s, "LIMIT 20;\n```", "LIMIT 50;\n```", 1)
			},
			want: "drifted from deploy/terraform/property_graph.tf property_graph_sample_queries",
		},
		{
			name: "edge_view_swaps_delegation_direction",
			file: pgDataformEdgesFile,
			edit: func(s string) string {
				s = strings.Replace(s, "CONCAT('agent:', TO_JSON_STRING([parent.trace_id, parent.service_name, parent.resolved_agent_name])) AS source_node_id", "CONCAT('agent:', TO_JSON_STRING([parent.trace_id, parent.service_name, parent.resolved_agent_name])) AS destination_node_id", 1)
				return strings.Replace(s, "CONCAT('agent:', TO_JSON_STRING([child.trace_id, child.service_name, child.resolved_agent_name])) AS destination_node_id", "CONCAT('agent:', TO_JSON_STRING([child.trace_id, child.service_name, child.resolved_agent_name])) AS source_node_id", 1)
			},
			want: `CONCAT('agent:', TO_JSON_STRING([parent.trace_id, parent.service_name, parent.resolved_agent_name])) AS source_node_id`,
		},
		{
			name: "edge_view_swaps_tool_direction",
			file: pgDataformEdgesFile,
			edit: func(s string) string {
				s = strings.Replace(s, "CONCAT('agent:', TO_JSON_STRING([trace_id, service_name, resolved_agent_name])) AS source_node_id", "CONCAT('agent:', TO_JSON_STRING([trace_id, service_name, resolved_agent_name])) AS destination_node_id", 1)
				return strings.Replace(s, "CONCAT('tool:', TO_JSON_STRING([trace_id, service_name, resolved_tool_name])) AS destination_node_id", "CONCAT('tool:', TO_JSON_STRING([trace_id, service_name, resolved_tool_name])) AS source_node_id", 1)
			},
			want: `CONCAT('agent:', TO_JSON_STRING([trace_id, service_name, resolved_agent_name])) AS source_node_id`,
		},
		{
			name: "dataform_ddl_swaps_source_destination_keys",
			file: pgDataformGraphFile,
			edit: func(s string) string {
				s = strings.Replace(s, "SOURCE KEY (source_node_id)", "SOURCE KEY (destination_node_id)", 1)
				return strings.Replace(s, "DESTINATION KEY (destination_node_id)", "DESTINATION KEY (source_node_id)", 1)
			},
			want: "SOURCE KEY is (destination_node_id), want (source_node_id)",
		},
		{
			name: "terraform_ddl_swaps_source_destination_keys",
			file: pgTerraformFile,
			edit: func(s string) string {
				s = strings.Replace(s, "SOURCE KEY (source_node_id)", "SOURCE KEY (destination_node_id)", 1)
				return strings.Replace(s, "DESTINATION KEY (destination_node_id)", "DESTINATION KEY (source_node_id)", 1)
			},
			want: "SOURCE KEY is (destination_node_id), want (source_node_id)",
		},
		{
			name: "dataform_ddl_rekeys_node_onto_non_unique_name",
			file: pgDataformGraphFile,
			edit: func(s string) string {
				s = strings.Replace(s, "KEY (node_id)", "KEY (node_name)", 1)
				return strings.ReplaceAll(s, "REFERENCES TrajectoryNode (node_id)", "REFERENCES TrajectoryNode (node_name)")
			},
			want: "KEY is (node_name), want (node_id)",
		},
		{
			name: "dataform_ddl_rekeys_edge_onto_non_unique_type",
			file: pgDataformGraphFile,
			edit: func(s string) string {
				return strings.Replace(s, "KEY (edge_id)", "KEY (edge_type)", 1)
			},
			want: "KEY is (edge_type), want (edge_id)",
		},
		{
			name: "tf_test_default_off_overrides_default",
			file: pgTerraformTestFile,
			edit: func(s string) string {
				return strings.Replace(s, "run \"property_graph_default_off\" {\n  command = plan\n", "run \"property_graph_default_off\" {\n  command = plan\n\n  variables {\n    enable_property_graph_ddl = false\n  }\n", 1)
			},
			want: `must omit enable_property_graph_ddl from variables so it exercises the variable default`,
		},
		{
			name: "node_view_reverses_agent_precedence",
			file: pgDataformNodesFile,
			edit: func(s string) string {
				return strings.Replace(
					s,
					"        NULLIF(TRIM(agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)]), ''),\n        NULLIF(TRIM(nearest_agent_name), ''),\n        NULLIF(TRIM(gen_ai_agent_name), '')",
					"        NULLIF(TRIM(gen_ai_agent_name), ''),\n        NULLIF(TRIM(agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)]), ''),\n        NULLIF(TRIM(nearest_agent_name), '')",
					1,
				)
			},
			want: "must resolve agent_path and nearest_agent_name ahead of gen_ai_agent_name",
		},
		{
			name: "edge_view_reverses_agent_precedence",
			file: pgDataformEdgesFile,
			edit: func(s string) string {
				return strings.Replace(
					s,
					"        NULLIF(TRIM(agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)]), ''),\n        NULLIF(TRIM(nearest_agent_name), ''),\n        NULLIF(TRIM(gen_ai_agent_name), '')",
					"        NULLIF(TRIM(gen_ai_agent_name), ''),\n        NULLIF(TRIM(agent_path[SAFE_OFFSET(ARRAY_LENGTH(agent_path) - 1)]), ''),\n        NULLIF(TRIM(nearest_agent_name), '')",
					1,
				)
			},
			want: "must resolve agent_path and nearest_agent_name ahead of gen_ai_agent_name",
		},
		{
			name: "node_view_uses_any_value_agent_id",
			file: pgDataformNodesFile,
			edit: func(s string) string {
				return strings.Replace(s, "MAX(NULLIF(TRIM(agent_id), '')) AS agent_id", "ANY_VALUE(agent_id) AS agent_id", 1)
			},
			want: "MAX(NULLIF(TRIM(agent_id), '')) AS agent_id",
		},
		{
			name: "terraform_sample_query_horizontal_agg_in_columns",
			file: pgTerraformFile,
			edit: func(s string) string {
				return strings.Replace(
					s,
					"        LET total_duration_ms = SUM(e.duration_ms)\n        LET hop_count = ARRAY_LENGTH(e)\n        RETURN\n          src.trace_id AS trace_id,\n          src.node_name AS ancestor_agent,\n          dst.node_name AS leaf_agent,\n          src.service_name AS service_name,\n          hop_count,\n          total_duration_ms",
					"        COLUMNS (\n          src.trace_id AS trace_id,\n          src.node_name AS ancestor_agent,\n          dst.node_name AS leaf_agent,\n          src.service_name AS service_name,\n          ARRAY_LENGTH(e) AS hop_count,\n          SUM(e.duration_ms) AS total_duration_ms\n        )",
					1,
				)
			},
			want: "not allowed directly inside COLUMNS (...)",
		},
		{
			name: "terraform_sample_query_horizontal_agg_in_return",
			file: pgTerraformFile,
			edit: func(s string) string {
				return strings.Replace(
					s,
					"          total_duration_ms\n      )\n      GROUP BY ancestor_agent, leaf_agent, service_name",
					"          SUM(e.duration_ms) AS total_duration_ms\n      )\n      GROUP BY ancestor_agent, leaf_agent, service_name",
					1,
				)
			},
			want: "not allowed directly inside RETURN",
		},
		{
			name: "dataform_graph_missing_has_output",
			file: pgDataformGraphFile,
			edit: func(s string) string {
				return strings.Replace(s, "  hasOutput: true,\n", "", 1)
			},
			want: "hasOutput: true",
		},
		{
			name: "cls_protected_column_in_node_view",
			file: pgDataformNodesFile,
			edit: func(s string) string {
				return strings.Replace(s, "  last_seen_time", "  last_seen_time,\n  CAST(NULL AS STRING) AS status_message", 1)
			},
			want: "status_message",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			broken := maps.Clone(base)
			orig, ok := broken[tc.file]
			if !ok {
				t.Fatalf("missing file %s", tc.file)
			}
			edited := tc.edit(orig)
			if edited == orig {
				t.Fatalf("mutation %s did not change %s", tc.name, tc.file)
			}
			broken[tc.file] = edited
			probs := pgValidateAll(broken)
			if !containsText(probs, tc.want) {
				t.Fatalf("mutation %s did not report %q; got:\n  %s", tc.name, tc.want, strings.Join(probs, "\n  "))
			}
		})
	}
}
