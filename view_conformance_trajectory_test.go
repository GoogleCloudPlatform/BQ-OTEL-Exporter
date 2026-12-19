// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

var trajectoryBaseCols = []string{
	"start_time", "end_time", "duration_nano", "duration_ms",
	"trace_id", "span_id", "parent_span_id", "service_name",
	"span_name", "span_kind", "status_code", "status_message",
	"gen_ai_operation_name", "gen_ai_system", "gen_ai_provider_name",
	"gen_ai_request_model", "gen_ai_response_model",
	"gen_ai_agent_id", "gen_ai_agent_name", "gen_ai_agent_version",
	"gen_ai_main_agent_id", "gen_ai_main_agent_name",
	"gen_ai_tool_name", "gen_ai_tool_call_id",
	"gen_ai_usage_input_tokens", "gen_ai_usage_output_tokens", "gen_ai_usage_reasoning_tokens",
	"gen_ai_usage_cache_read_input_tokens", "gen_ai_usage_cache_creation_input_tokens",
	"adk_session_id", "adk_invocation_id", "adk_user_id",
	"error_type",
}

const (
	trajectoryMaxDepth       = 16
	trajectoryLookbackMicros = int64(24 * time.Hour / time.Microsecond)
	trajectorySkewMicros     = int64(time.Hour / time.Microsecond)
)

type trajectoryWorkItem struct {
	row     map[string]any
	depth   int64
	visited []string
}

func equalNullableString(a, b any) bool {
	sa, oka := a.(string)
	sb, okb := b.(string)
	if !oka && !okb {
		return true
	}
	return oka && okb && sa == sb
}

func isAgentOperation(op string) bool {
	return op == "invoke_agent" || op == "create_agent"
}

func copyTrajectoryBaseCols(src map[string]any) map[string]any {
	dst := make(map[string]any, len(trajectoryBaseCols)+9)
	for _, col := range trajectoryBaseCols {
		if v, ok := src[col]; ok && v != nil {
			dst[col] = v
		}
	}
	return dst
}

// declaredAgentName is declared_agent_name in the spans CTE of
// v_gen_ai_agent_trajectory: the agent name a span's own attributes declare,
// gen_ai.agent.name and then gcp.vertex.agent.name, without the service_name
// fallback that gen_ai_agent_name has.
func declaredAgentName(t testing.TB, s map[string]any) (string, bool) {
	t.Helper()
	a := parseAttrs(t, s)
	if name, ok := a.jsonValue("gen_ai.agent.name"); ok {
		return name, true
	}
	return a.jsonValue("gcp.vertex.agent.name")
}

// agentPathName is agent_path_name in the spans CTE: the declared agent name,
// or gen_ai_agent_name for an invoke_agent or create_agent span that declares
// none.
func agentPathName(t testing.TB, s map[string]any) (string, bool) {
	t.Helper()
	if name, ok := declaredAgentName(t, s); ok {
		return name, true
	}
	if op, _ := colString(s, "gen_ai_operation_name"); isAgentOperation(op) {
		return colString(s, "gen_ai_agent_name")
	}
	return "", false
}

// reportsTokens matches the token-bearing test of v_gen_ai_agent_trajectory:
// an input, output, reasoning, cache-read, or cache-creation token count that
// is not NULL, an explicit 0 included.
func reportsTokens(s map[string]any) bool {
	_, hasIn := colInt(s, "gen_ai_usage_input_tokens")
	_, hasOut := colInt(s, "gen_ai_usage_output_tokens")
	_, hasReasoning := colInt(s, "gen_ai_usage_reasoning_tokens")
	_, hasCacheRead := colInt(s, "gen_ai_usage_cache_read_input_tokens")
	_, hasCacheCreation := colInt(s, "gen_ai_usage_cache_creation_input_tokens")
	return hasIn || hasOut || hasReasoning || hasCacheRead || hasCacheCreation
}

// tokenCoverage holds the LOGICAL_OR per-family descendant token coverage for
// a parent span in token_parent_coverage.
type tokenCoverage struct {
	hasInput         bool
	hasOutput        bool
	hasReasoning     bool
	hasCacheRead     bool
	hasCacheCreation bool
}

func recordTokenCoverage(cov map[string]tokenCoverage, key string, child map[string]any) {
	_, hasIn := colInt(child, "gen_ai_usage_input_tokens")
	_, hasOut := colInt(child, "gen_ai_usage_output_tokens")
	_, hasReas := colInt(child, "gen_ai_usage_reasoning_tokens")
	_, hasCacheRead := colInt(child, "gen_ai_usage_cache_read_input_tokens")
	_, hasCacheCreation := colInt(child, "gen_ai_usage_cache_creation_input_tokens")
	if !hasIn && !hasOut && !hasReas && !hasCacheRead && !hasCacheCreation {
		return
	}
	cur := cov[key]
	cur.hasInput = cur.hasInput || hasIn
	cur.hasOutput = cur.hasOutput || hasOut
	cur.hasReasoning = cur.hasReasoning || hasReas
	cur.hasCacheRead = cur.hasCacheRead || hasCacheRead
	cur.hasCacheCreation = cur.hasCacheCreation || hasCacheCreation
	cov[key] = cur
}

// canonicalSpanBetter reports whether row a wins over row b in the spans CTE's
// QUALIFY ROW_NUMBER() OVER (PARTITION BY trace_id, service_name, span_id
// ORDER BY start_time ASC, end_time DESC, span_name ASC, duration_nano DESC).
// In GoogleSQL, ASC orders NULLS FIRST and DESC orders NULLS LAST.
func canonicalSpanBetter(a, b map[string]any) bool {
	aStart, aHasStart := colInt(a, "start_time")
	bStart, bHasStart := colInt(b, "start_time")
	if aHasStart != bHasStart {
		return !aHasStart
	}
	if aStart != bStart {
		return aStart < bStart
	}
	aEnd, aHasEnd := colInt(a, "end_time")
	bEnd, bHasEnd := colInt(b, "end_time")
	if aHasEnd != bHasEnd {
		return aHasEnd
	}
	if aEnd != bEnd {
		return aEnd > bEnd
	}
	aName, aHasName := colString(a, "span_name")
	bName, bHasName := colString(b, "span_name")
	if aHasName != bHasName {
		return !aHasName
	}
	if aName != bName {
		return aName < bName
	}
	aDur, aHasDur := colInt(a, "duration_nano")
	bDur, bHasDur := colInt(b, "duration_nano")
	if aHasDur != bHasDur {
		return aHasDur
	}
	return aDur > bDur
}

func canonicalizeTrajectorySpans(spans []map[string]any) []map[string]any {
	winners := make(map[string]map[string]any, len(spans))
	var order []string
	for _, s := range spans {
		k := groupKey(s["trace_id"], s["service_name"], s["span_id"])
		cur, seen := winners[k]
		if !seen {
			order = append(order, k)
		}
		if !seen || canonicalSpanBetter(s, cur) {
			winners[k] = s
		}
	}
	out := make([]map[string]any, 0, len(order))
	for _, k := range order {
		out = append(out, winners[k])
	}
	return out
}

// trajectorySpans is v_gen_ai_spans as v_gen_ai_agent_trajectory reads it:
// the genAISpansView rows together with the attributes column that the view
// passes through and genAISpansView leaves out, which declared_agent_name is
// read from. Each deduplicated span goes through genAISpansView on its own, so
// the rows and their order are those of genAISpansView over all of them.
func trajectorySpans(t *testing.T, rawSpans []map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, s := range spansDedup.apply(rawSpans) {
		for _, row := range genAISpansView(t, []map[string]any{s}) {
			if a, ok := s["attributes"]; ok {
				row["attributes"] = a
			}
			out = append(out, row)
		}
	}
	return out
}

// genAIAgentTrajectoryView evaluates v_gen_ai_agent_trajectory over the rows
// of v_gen_ai_spans, attributes column included.
func genAIAgentTrajectoryView(t testing.TB, spans []map[string]any) []map[string]any {
	t.Helper()
	spans = canonicalizeTrajectorySpans(spans)
	parentIDs := make(map[string]bool)
	tokenParentCoverage := make(map[string]tokenCoverage)
	for _, s := range spans {
		parent, hasParent := colString(s, "parent_span_id")
		if !hasParent || parent == "" {
			continue
		}
		key := groupKey(s["trace_id"], s["service_name"], parent)
		parentIDs[key] = true
	}

	var emitted []map[string]any
	var frontier []trajectoryWorkItem

	// Anchor member: true roots and orphan roots whose parent_span_id is absent
	// within [-24h, +1h] for the same (trace_id, service_name).
	for _, s := range spans {
		parent, hasParent := colString(s, "parent_span_id")
		sStart, _ := colInt(s, "start_time")
		hasMatchingParent := false
		if hasParent && parent != "" {
			for _, p := range spans {
				if p["trace_id"] != s["trace_id"] {
					continue
				}
				pSpanID, _ := colString(p, "span_id")
				if pSpanID != parent {
					continue
				}
				if !equalNullableString(s["service_name"], p["service_name"]) {
					continue
				}
				pStart, _ := colInt(p, "start_time")
				if pStart >= sStart-trajectoryLookbackMicros && pStart <= sStart+trajectorySkewMicros {
					hasMatchingParent = true
					break
				}
			}
		}
		if hasParent && parent != "" && hasMatchingParent {
			continue
		}

		row := copyTrajectoryBaseCols(s)
		spanID, _ := colString(s, "span_id")
		op, _ := colString(s, "gen_ai_operation_name")
		declared, hasDeclared := declaredAgentName(t, s)

		row["depth"] = int64(0)
		row["root_span_id"] = spanID
		if isAgentOperation(op) || hasDeclared {
			row["nearest_agent_span_id"] = spanID
			if hasDeclared {
				row["nearest_agent_name"] = declared
			} else if name, ok := colString(s, "gen_ai_agent_name"); ok {
				row["nearest_agent_name"] = name
			}
		}
		if name, ok := agentPathName(t, s); ok {
			row["agent_path"] = []string{name}
		} else {
			row["agent_path"] = []string{}
		}
		row["is_orphan"] = hasParent && parent != ""

		item := trajectoryWorkItem{
			row:     row,
			depth:   0,
			visited: []string{spanID},
		}
		emitted = append(emitted, row)
		frontier = append(frontier, item)
	}

	// Recursive member: breadth-first traversal up to depth < 16 with cycle guard.
	for len(frontier) > 0 {
		var nextFrontier []trajectoryWorkItem
		for _, tItem := range frontier {
			if tItem.depth >= trajectoryMaxDepth {
				continue
			}
			tRow := tItem.row
			tSpanID, _ := colString(tRow, "span_id")
			tStart, _ := colInt(tRow, "start_time")

			for _, c := range spans {
				if c["trace_id"] != tRow["trace_id"] {
					continue
				}
				cParent, hasParent := colString(c, "parent_span_id")
				if !hasParent || cParent != tSpanID {
					continue
				}
				if !equalNullableString(c["service_name"], tRow["service_name"]) {
					continue
				}
				cStart, _ := colInt(c, "start_time")
				if cStart < tStart-trajectorySkewMicros || cStart > tStart+trajectoryLookbackMicros {
					continue
				}
				cSpanID, _ := colString(c, "span_id")
				if slices.Contains(tItem.visited, cSpanID) {
					continue
				}

				row := copyTrajectoryBaseCols(c)
				cOp, _ := colString(c, "gen_ai_operation_name")
				cDeclared, cHasDeclared := declaredAgentName(t, c)

				row["depth"] = tItem.depth + 1
				row["root_span_id"] = tRow["root_span_id"]

				if isAgentOperation(cOp) || (tRow["nearest_agent_span_id"] == nil && cHasDeclared) {
					row["nearest_agent_span_id"] = cSpanID
					if cHasDeclared {
						row["nearest_agent_name"] = cDeclared
					} else if name, ok := colString(c, "gen_ai_agent_name"); ok {
						row["nearest_agent_name"] = name
					}
				} else {
					for _, col := range []string{"nearest_agent_span_id", "nearest_agent_name"} {
						if v := tRow[col]; v != nil {
							row[col] = v
						}
					}
				}

				prevPath := tRow["agent_path"].([]string)
				nextPath := slices.Clone(prevPath)
				if name, ok := agentPathName(t, c); ok && (len(nextPath) == 0 || nextPath[len(nextPath)-1] != name) {
					nextPath = append(nextPath, name)
				}
				row["agent_path"] = nextPath
				row["is_orphan"] = tRow["is_orphan"]

				nextVisited := append(slices.Clone(tItem.visited), cSpanID)
				item := trajectoryWorkItem{
					row:     row,
					depth:   tItem.depth + 1,
					visited: nextVisited,
				}
				emitted = append(emitted, row)
				nextFrontier = append(nextFrontier, item)
			}
		}
		frontier = nextFrontier
	}

	// emitted_ancestors: walk upward along parent_span_id -> span_id across all
	// emitted rows in trajectory (up to 32 hops, cycle-guarded by path_span_ids).
	type ancestorHop struct {
		descendant map[string]any
		descSpanID string
		descStart  int64
		ancestor   map[string]any
		ancSpanID  string
		ancParent  string
		ancStart   int64
		hop        int
		path       []string
	}
	var allAncestorHops []ancestorHop
	var ancFrontier []ancestorHop
	reachable := make(map[string]bool)

	for _, c := range emitted {
		cParent, hasParent := colString(c, "parent_span_id")
		if !hasParent || cParent == "" {
			continue
		}
		cSpanID, _ := colString(c, "span_id")
		cStart, _ := colInt(c, "start_time")
		for _, p := range emitted {
			if p["trace_id"] != c["trace_id"] || !equalNullableString(p["service_name"], c["service_name"]) {
				continue
			}
			pSpanID, _ := colString(p, "span_id")
			if pSpanID != cParent || pSpanID == cSpanID {
				continue
			}
			pParent, _ := colString(p, "parent_span_id")
			pStart, _ := colInt(p, "start_time")
			h := ancestorHop{
				descendant: c,
				descSpanID: cSpanID,
				descStart:  cStart,
				ancestor:   p,
				ancSpanID:  pSpanID,
				ancParent:  pParent,
				ancStart:   pStart,
				hop:        1,
				path:       []string{cSpanID, pSpanID},
			}
			allAncestorHops = append(allAncestorHops, h)
			ancFrontier = append(ancFrontier, h)
			reachable[groupKey(c["trace_id"], c["service_name"], cSpanID, pSpanID)] = true
		}
	}
	for len(ancFrontier) > 0 {
		var nextAnc []ancestorHop
		for _, ea := range ancFrontier {
			if ea.hop >= 32 || ea.ancParent == "" {
				continue
			}
			for _, p := range emitted {
				if p["trace_id"] != ea.descendant["trace_id"] || !equalNullableString(p["service_name"], ea.descendant["service_name"]) {
					continue
				}
				pSpanID, _ := colString(p, "span_id")
				if pSpanID != ea.ancParent || slices.Contains(ea.path, pSpanID) {
					continue
				}
				pParent, _ := colString(p, "parent_span_id")
				pStart, _ := colInt(p, "start_time")
				h := ancestorHop{
					descendant: ea.descendant,
					descSpanID: ea.descSpanID,
					descStart:  ea.descStart,
					ancestor:   p,
					ancSpanID:  pSpanID,
					ancParent:  pParent,
					ancStart:   pStart,
					hop:        ea.hop + 1,
					path:       append(slices.Clone(ea.path), pSpanID),
				}
				allAncestorHops = append(allAncestorHops, h)
				nextAnc = append(nextAnc, h)
				reachable[groupKey(ea.descendant["trace_id"], ea.descendant["service_name"], ea.descSpanID, pSpanID)] = true
			}
		}
		ancFrontier = nextAnc
	}

	// token_parent_coverage: aggregate per-family descendant token coverage per
	// ancestor, using reverse_path mutual reachability so only true cycle pairs
	// apply the (start_time, span_id) tie-breaker.
	for _, ea := range allAncestorHops {
		if !reportsTokens(ea.descendant) {
			continue
		}
		hasReversePath := reachable[groupKey(ea.descendant["trace_id"], ea.descendant["service_name"], ea.ancSpanID, ea.descSpanID)]
		if hasReversePath && (ea.descStart < ea.ancStart || (ea.descStart == ea.ancStart && ea.descSpanID <= ea.ancSpanID)) {
			continue
		}
		key := groupKey(ea.descendant["trace_id"], ea.descendant["service_name"], ea.ancSpanID)
		recordTokenCoverage(tokenParentCoverage, key, ea.descendant)
	}

	// Outer SELECT: partial-overlap token family suppression, step_index,
	// is_leaf, and is_token_leaf per (trace_id, service_name).
	partitions := make(map[string][]map[string]any)
	var partitionOrder []string
	for _, row := range emitted {
		pk := groupKey(row["trace_id"], row["service_name"])
		if _, ok := partitions[pk]; !ok {
			partitionOrder = append(partitionOrder, pk)
		}
		partitions[pk] = append(partitions[pk], row)
	}

	var out []map[string]any
	for _, pk := range partitionOrder {
		part := partitions[pk]
		sort.SliceStable(part, func(i, j int) bool {
			si, _ := colInt(part[i], "start_time")
			sj, _ := colInt(part[j], "start_time")
			if si != sj {
				return si < sj
			}
			idi, _ := colString(part[i], "span_id")
			idj, _ := colString(part[j], "span_id")
			return idi < idj
		})
		for idx, row := range part {
			row["step_index"] = int64(idx + 1)
			lk := groupKey(row["trace_id"], row["service_name"], row["span_id"])
			row["is_leaf"] = !parentIDs[lk]
			cov := tokenParentCoverage[lk]
			_, hasIn := colInt(row, "gen_ai_usage_input_tokens")
			_, hasOut := colInt(row, "gen_ai_usage_output_tokens")
			_, hasReas := colInt(row, "gen_ai_usage_reasoning_tokens")
			_, hasCacheRead := colInt(row, "gen_ai_usage_cache_read_input_tokens")
			_, hasCacheCreation := colInt(row, "gen_ai_usage_cache_creation_input_tokens")
			uncovIn := hasIn && !cov.hasInput
			uncovOut := hasOut && !cov.hasOutput
			uncovReas := hasReas && !cov.hasReasoning
			uncovCacheRead := hasCacheRead && !cov.hasCacheRead
			uncovCacheCreation := hasCacheCreation && !cov.hasCacheCreation
			if cov.hasInput && (uncovOut || uncovReas || uncovCacheRead || uncovCacheCreation) {
				delete(row, "gen_ai_usage_input_tokens")
			}
			if cov.hasOutput && (uncovIn || uncovReas || uncovCacheRead || uncovCacheCreation) {
				delete(row, "gen_ai_usage_output_tokens")
			}
			if cov.hasReasoning && (uncovIn || uncovOut || uncovCacheRead || uncovCacheCreation) {
				delete(row, "gen_ai_usage_reasoning_tokens")
			}
			if cov.hasCacheRead && (uncovIn || uncovOut || uncovReas || uncovCacheCreation) {
				delete(row, "gen_ai_usage_cache_read_input_tokens")
			}
			if cov.hasCacheCreation && (uncovIn || uncovOut || uncovReas || uncovCacheRead) {
				delete(row, "gen_ai_usage_cache_creation_input_tokens")
			}
			row["is_token_leaf"] = uncovIn || uncovOut || uncovReas || uncovCacheRead || uncovCacheCreation
			out = append(out, row)
		}
	}
	return out
}

// genAIAgentTrajectoryTVF evaluates
// tvf_gen_ai_agent_trajectory(start_ts, end_ts, context_start_ts, context_end_ts)
// over the rows of v_gen_ai_spans using a 1-to-1 CTE-by-CTE transliteration of
// schema.GenAIAgentTrajectoryTVFQuery:
//   - spans: [context_start_ts, context_end_ts) horizon scan + canonicalization
//   - topo_raw: per-(trace_id, service_name) node array sorted by (start_time, span_id)
//   - topo_edges: raw_parent_idx and [-24h, +1h]-bounded tree_parent_idx
//   - topo_walks: 16-hop ancestor walk computing root_to_self and depth (0..16, or 17)
//   - topo_emitted: emitted_parent_idxs for emitted-to-emitted edges (depth <= 16)
//   - topo_ancestors: 1..32-hop distinct ancestor sets (emitted_ancs)
//   - topo_cov: mutual-reachability token coverage per ancestor index (cov_rows)
//   - resolved_topology + trajectory: depth <= 16 projection, step_index, is_leaf candidate
//   - outer SELECT: WHERE t.start_time >= startTS AND t.start_time < endTS
func genAIAgentTrajectoryTVF(t testing.TB, rawViewSpans []map[string]any, startTS, endTS, contextStartTS, contextEndTS int64) []map[string]any {
	t.Helper()
	var windowSpans []map[string]any
	for _, s := range rawViewSpans {
		st, _ := colInt(s, "start_time")
		if st >= contextStartTS && st < contextEndTS {
			windowSpans = append(windowSpans, s)
		}
	}
	spans := canonicalizeTrajectorySpans(windowSpans)

	type topoNode struct {
		span              map[string]any
		startTime         int64
		spanID            string
		parentSpanID      string
		hasParentID       bool
		isAgentOp         bool
		hasDeclaredAgent  bool
		hasResolvedAgent  bool
		resolvedAgentName string
		agentPathName     string
		hasAgentPathName  bool
		hasIn             bool
		hasOut            bool
		hasReas           bool
		hasCacheRead      bool
		hasCacheCreation  bool
	}
	type topoEdge struct {
		rawParentIdx  int
		treeParentIdx int
	}
	type treeWalkInfo struct {
		rootToSelf []int
		depth      int
	}

	// topo_raw CTE: GROUP BY trace_id, service_name ordered by (start_time ASC, span_id ASC).
	groups := make(map[string][]map[string]any)
	var groupOrder []string
	for _, s := range spans {
		pk := groupKey(s["trace_id"], s["service_name"])
		if _, ok := groups[pk]; !ok {
			groupOrder = append(groupOrder, pk)
		}
		groups[pk] = append(groups[pk], s)
	}

	var out []map[string]any
	for _, pk := range groupOrder {
		rawNodes := groups[pk]
		nodes := make([]topoNode, len(rawNodes))
		for i, s := range rawNodes {
			st, _ := colInt(s, "start_time")
			spanID, _ := colString(s, "span_id")
			parentID, hasParent := colString(s, "parent_span_id")
			op, _ := colString(s, "gen_ai_operation_name")
			decName, hasDec := declaredAgentName(t, s)
			resName := decName
			hasRes := hasDec
			if !hasDec {
				resName, hasRes = colString(s, "gen_ai_agent_name")
			}
			apName, hasAP := agentPathName(t, s)
			_, hasIn := colInt(s, "gen_ai_usage_input_tokens")
			_, hasOut := colInt(s, "gen_ai_usage_output_tokens")
			_, hasReas := colInt(s, "gen_ai_usage_reasoning_tokens")
			_, hasCacheRead := colInt(s, "gen_ai_usage_cache_read_input_tokens")
			_, hasCacheCreation := colInt(s, "gen_ai_usage_cache_creation_input_tokens")
			nodes[i] = topoNode{
				span:              s,
				startTime:         st,
				spanID:            spanID,
				parentSpanID:      parentID,
				hasParentID:       hasParent && parentID != "",
				isAgentOp:         isAgentOperation(op),
				hasDeclaredAgent:  hasDec,
				hasResolvedAgent:  hasRes,
				resolvedAgentName: resName,
				agentPathName:     apName,
				hasAgentPathName:  hasAP,
				hasIn:             hasIn,
				hasOut:            hasOut,
				hasReas:           hasReas,
				hasCacheRead:      hasCacheRead,
				hasCacheCreation:  hasCacheCreation,
			}
		}
		sort.SliceStable(nodes, func(i, j int) bool {
			if nodes[i].startTime != nodes[j].startTime {
				return nodes[i].startTime < nodes[j].startTime
			}
			return nodes[i].spanID < nodes[j].spanID
		})

		// topo_edges CTE: resolve raw_parent_idx and [-24h, +1h]-bounded tree_parent_idx.
		edges := make([]topoEdge, len(nodes))
		hasRawChild := make([]bool, len(nodes))
		for i, n := range nodes {
			rawIdx := -1
			treeIdx := -1
			if n.hasParentID {
				for j, p := range nodes {
					if p.spanID == n.parentSpanID {
						rawIdx = j
						if p.startTime >= n.startTime-trajectoryLookbackMicros && p.startTime <= n.startTime+trajectorySkewMicros {
							treeIdx = j
						}
						break
					}
				}
			}
			edges[i] = topoEdge{rawParentIdx: rawIdx, treeParentIdx: treeIdx}
			if rawIdx >= 0 {
				hasRawChild[rawIdx] = true
			}
		}

		// topo_walks CTE: walk e0..e16 parent pointers in tree_parent_idx.
		treeInfo := make([]treeWalkInfo, len(nodes))
		for i := range nodes {
			chain := []int{i}
			cur := i
			for range 16 {
				p := edges[cur].treeParentIdx
				if p < 0 {
					break
				}
				chain = append(chain, p)
				cur = p
			}
			depth := 17
			if len(chain) <= 16 || edges[cur].treeParentIdx < 0 {
				depth = len(chain) - 1
			}
			rootToSelf := make([]int, len(chain))
			for j, idx := range chain {
				rootToSelf[len(chain)-1-j] = idx
			}
			treeInfo[i] = treeWalkInfo{rootToSelf: rootToSelf, depth: depth}
		}

		// topo_emitted CTE: emitted-to-emitted immediate parent index for depth <= 16.
		emittedParentIdx := make([]int, len(nodes))
		for i := range nodes {
			rp := edges[i].rawParentIdx
			if treeInfo[i].depth <= 16 && rp >= 0 && rp != i && treeInfo[rp].depth <= 16 {
				emittedParentIdx[i] = rp
			} else {
				emittedParentIdx[i] = -1
			}
		}

		// topo_ancestors CTE: 1..32-hop distinct ancestor index sets (emitted_ancs).
		emittedAncs := make([]map[int]bool, len(nodes))
		for i := range nodes {
			ancs := make(map[int]bool)
			cur := i
			for range 32 {
				p := emittedParentIdx[cur]
				if p < 0 {
					break
				}
				if p != i {
					ancs[p] = true
				}
				cur = p
			}
			emittedAncs[i] = ancs
		}

		// topo_cov CTE: aggregate token coverage with mutual-reachability tie-break.
		covRows := make([]tokenCoverage, len(nodes))
		for dIdx, dNode := range nodes {
			if !dNode.hasIn && !dNode.hasOut && !dNode.hasReas && !dNode.hasCacheRead && !dNode.hasCacheCreation {
				continue
			}
			for ancIdx := range emittedAncs[dIdx] {
				aNode := nodes[ancIdx]
				if emittedAncs[ancIdx][dIdx] && (dNode.startTime < aNode.startTime || (dNode.startTime == aNode.startTime && dNode.spanID <= aNode.spanID)) {
					continue
				}
				cov := covRows[ancIdx]
				if dNode.hasIn {
					cov.hasInput = true
				}
				if dNode.hasOut {
					cov.hasOutput = true
				}
				if dNode.hasReas {
					cov.hasReasoning = true
				}
				if dNode.hasCacheRead {
					cov.hasCacheRead = true
				}
				if dNode.hasCacheCreation {
					cov.hasCacheCreation = true
				}
				covRows[ancIdx] = cov
			}
		}

		// resolved_topology + trajectory + outer SELECT.
		// nodes are already ordered by (start_time ASC, span_id ASC), so emitted
		// order inside each (trace_id, service_name) partition gives step_index.
		var stepIndex int64
		for i, n := range nodes {
			ti := treeInfo[i]
			if ti.depth > 16 {
				continue
			}
			stepIndex++
			if n.startTime < startTS || n.startTime >= endTS {
				continue
			}

			row := copyTrajectoryBaseCols(n.span)
			row["depth"] = int64(ti.depth)
			rootNode := nodes[ti.rootToSelf[0]]
			row["root_span_id"] = rootNode.spanID

			lastAgentOpIdx := -1
			firstDeclaredIdx := -1
			for _, pIdx := range ti.rootToSelf {
				pn := nodes[pIdx]
				if pn.isAgentOp {
					lastAgentOpIdx = pIdx
				}
				if firstDeclaredIdx < 0 && pn.hasDeclaredAgent {
					firstDeclaredIdx = pIdx
				}
			}
			if lastAgentOpIdx >= 0 {
				agNode := nodes[lastAgentOpIdx]
				row["nearest_agent_span_id"] = agNode.spanID
				if agNode.hasResolvedAgent {
					row["nearest_agent_name"] = agNode.resolvedAgentName
				}
			} else if firstDeclaredIdx >= 0 {
				decNode := nodes[firstDeclaredIdx]
				row["nearest_agent_span_id"] = decNode.spanID
				row["nearest_agent_name"] = decNode.resolvedAgentName
			}

			agentPath := []string{}
			for _, pIdx := range ti.rootToSelf {
				pn := nodes[pIdx]
				if !pn.hasAgentPathName {
					continue
				}
				if len(agentPath) == 0 || agentPath[len(agentPath)-1] != pn.agentPathName {
					agentPath = append(agentPath, pn.agentPathName)
				}
			}
			row["agent_path"] = agentPath
			row["is_orphan"] = rootNode.hasParentID
			row["step_index"] = stepIndex
			row["is_leaf"] = !hasRawChild[i]

			cov := covRows[i]
			uncovIn := n.hasIn && !cov.hasInput
			uncovOut := n.hasOut && !cov.hasOutput
			uncovReas := n.hasReas && !cov.hasReasoning
			uncovCacheRead := n.hasCacheRead && !cov.hasCacheRead
			uncovCacheCreation := n.hasCacheCreation && !cov.hasCacheCreation
			if cov.hasInput && (uncovOut || uncovReas || uncovCacheRead || uncovCacheCreation) {
				delete(row, "gen_ai_usage_input_tokens")
			}
			if cov.hasOutput && (uncovIn || uncovReas || uncovCacheRead || uncovCacheCreation) {
				delete(row, "gen_ai_usage_output_tokens")
			}
			if cov.hasReasoning && (uncovIn || uncovOut || uncovCacheRead || uncovCacheCreation) {
				delete(row, "gen_ai_usage_reasoning_tokens")
			}
			if cov.hasCacheRead && (uncovIn || uncovOut || uncovReas || uncovCacheCreation) {
				delete(row, "gen_ai_usage_cache_read_input_tokens")
			}
			if cov.hasCacheCreation && (uncovIn || uncovOut || uncovReas || uncovCacheRead) {
				delete(row, "gen_ai_usage_cache_creation_input_tokens")
			}
			row["is_token_leaf"] = uncovIn || uncovOut || uncovReas || uncovCacheRead || uncovCacheCreation
			out = append(out, row)
		}
	}
	return out
}

func TestScenarioMultiAgentTrajectoryView(t *testing.T) {
	rig := newConformanceRig(t)
	rig.pushTraces(t, loadTraces(t, "multi_agent/traces.json"))

	rawSpans := rig.srv.Rows("otel_spans")
	spans := trajectorySpans(t, rawSpans)
	traj := genAIAgentTrajectoryView(t, spans)
	tvfTraj := genAIAgentTrajectoryTVF(t, spans, 0, int64(1)<<60, 0, int64(1)<<60)
	if !reflect.DeepEqual(tvfTraj, traj) {
		t.Fatalf("tvf_gen_ai_agent_trajectory rows differed from v_gen_ai_agent_trajectory:\ngot:  %#v\nwant: %#v", tvfTraj, traj)
	}

	if len(traj) != 8 {
		t.Fatalf("v_gen_ai_agent_trajectory rows = %d, want 8", len(traj))
	}

	// Trace 1: 4bf92f3577b34da6a3ce929d0e0e4736 (7 spans).
	requireCols(t, "span_01 (root planner)", onlyRow(t, "span_01", traj, "span_id", "00f067aa0ba902b7"), map[string]any{
		"trace_id":              "4bf92f3577b34da6a3ce929d0e0e4736",
		"parent_span_id":        nil,
		"service_name":          "multi-agent-planner",
		"gen_ai_operation_name": "invoke_agent",
		"gen_ai_agent_name":     "planner",
		"gen_ai_main_agent_id":  "agent-planner-1",
		"depth":                 int64(0),
		"root_span_id":          "00f067aa0ba902b7",
		"nearest_agent_span_id": "00f067aa0ba902b7",
		"nearest_agent_name":    "planner",
		"agent_path":            []string{"planner"},
		"is_orphan":             false,
		"step_index":            int64(1),
		"is_leaf":               false,
		"is_token_leaf":         false,
	})

	requireCols(t, "span_02 (planner chat)", onlyRow(t, "span_02", traj, "span_id", "00f067aa0ba902b8"), map[string]any{
		"parent_span_id":            "00f067aa0ba902b7",
		"gen_ai_operation_name":     "chat",
		"gen_ai_agent_name":         "planner",
		"gen_ai_usage_input_tokens": int64(200),
		"depth":                     int64(1),
		"root_span_id":              "00f067aa0ba902b7",
		"nearest_agent_span_id":     "00f067aa0ba902b7",
		"nearest_agent_name":        "planner",
		"agent_path":                []string{"planner"},
		"is_orphan":                 false,
		"step_index":                int64(2),
		"is_leaf":                   true,
		"is_token_leaf":             true,
	})

	requireCols(t, "span_03 (delegated researcher)", onlyRow(t, "span_03", traj, "span_id", "00f067aa0ba902b9"), map[string]any{
		"parent_span_id":        "00f067aa0ba902b7",
		"gen_ai_operation_name": "invoke_agent",
		"gen_ai_agent_name":     "researcher",
		"depth":                 int64(1),
		"root_span_id":          "00f067aa0ba902b7",
		"nearest_agent_span_id": "00f067aa0ba902b9",
		"nearest_agent_name":    "researcher",
		"agent_path":            []string{"planner", "researcher"},
		"is_orphan":             false,
		"step_index":            int64(3),
		"is_leaf":               false,
		"is_token_leaf":         false,
	})

	requireCols(t, "span_04b (failed chat, rate_limited)", onlyRow(t, "span_04b", traj, "span_id", "00f067aa0ba902bb"), map[string]any{
		"parent_span_id":        "00f067aa0ba902b9",
		"gen_ai_operation_name": "chat",
		"gen_ai_agent_name":     "researcher",
		"error_type":            "rate_limited",
		"depth":                 int64(2),
		"root_span_id":          "00f067aa0ba902b7",
		"nearest_agent_span_id": "00f067aa0ba902b9",
		"nearest_agent_name":    "researcher",
		"agent_path":            []string{"planner", "researcher"},
		"is_orphan":             false,
		"step_index":            int64(4),
		"is_leaf":               true,
		"is_token_leaf":         false,
	})

	requireCols(t, "span_04 (retry chat)", onlyRow(t, "span_04", traj, "span_id", "00f067aa0ba902ba"), map[string]any{
		"parent_span_id":            "00f067aa0ba902b9",
		"gen_ai_operation_name":     "chat",
		"gen_ai_agent_name":         "researcher",
		"gen_ai_usage_input_tokens": int64(300),
		"depth":                     int64(2),
		"root_span_id":              "00f067aa0ba902b7",
		"nearest_agent_span_id":     "00f067aa0ba902b9",
		"nearest_agent_name":        "researcher",
		"agent_path":                []string{"planner", "researcher"},
		"is_orphan":                 false,
		"step_index":                int64(5),
		"is_leaf":                   true,
		"is_token_leaf":             true,
	})

	requireCols(t, "span_05 (parallel execute_sql)", onlyRow(t, "span_05", traj, "span_id", "00f067aa0ba902bc"), map[string]any{
		"parent_span_id":        "00f067aa0ba902b9",
		"gen_ai_operation_name": "execute_tool",
		"gen_ai_tool_name":      "execute_sql",
		"depth":                 int64(2),
		"root_span_id":          "00f067aa0ba902b7",
		"nearest_agent_span_id": "00f067aa0ba902b9",
		"nearest_agent_name":    "researcher",
		"agent_path":            []string{"planner", "researcher"},
		"is_orphan":             false,
		"step_index":            int64(6),
		"is_leaf":               true,
		"is_token_leaf":         false,
	})

	requireCols(t, "span_06 (parallel search_docs timeout)", onlyRow(t, "span_06", traj, "span_id", "00f067aa0ba902bd"), map[string]any{
		"parent_span_id":        "00f067aa0ba902b9",
		"gen_ai_operation_name": "execute_tool",
		"gen_ai_tool_name":      "search_docs",
		"error_type":            "ToolExecutionTimeout",
		"depth":                 int64(2),
		"root_span_id":          "00f067aa0ba902b7",
		"nearest_agent_span_id": "00f067aa0ba902b9",
		"nearest_agent_name":    "researcher",
		"agent_path":            []string{"planner", "researcher"},
		"is_orphan":             false,
		"step_index":            int64(7),
		"is_leaf":               true,
		"is_token_leaf":         false,
	})

	// Summing tokens over is_token_leaf == true in Trace 1 reproduces the root
	// totals (500 input, 300 output, 120 reasoning) without double counting.
	var leafInput, leafOutput, leafReasoning int64
	for _, r := range traj {
		if r["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" {
			continue
		}
		if leaf, _ := r["is_token_leaf"].(bool); leaf {
			leafInput += intOrZero(r, "gen_ai_usage_input_tokens")
			leafOutput += intOrZero(r, "gen_ai_usage_output_tokens")
			leafReasoning += intOrZero(r, "gen_ai_usage_reasoning_tokens")
		}
	}
	if leafInput != 500 || leafOutput != 300 || leafReasoning != 120 {
		t.Errorf("is_token_leaf sums = (in=%d, out=%d, reasoning=%d), want (500, 300, 120)",
			leafInput, leafOutput, leafReasoning)
	}

	// Trace 2: 7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d (1 orphan span).
	requireCols(t, "span_orphan (missing parent)", onlyRow(t, "span_orphan", traj, "span_id", "1122334455667788"), map[string]any{
		"trace_id":              "7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d",
		"parent_span_id":        "deadbeefcafebabe",
		"gen_ai_operation_name": "invoke_agent",
		"gen_ai_agent_name":     "late_worker",
		"depth":                 int64(0),
		"root_span_id":          "1122334455667788",
		"nearest_agent_span_id": "1122334455667788",
		"nearest_agent_name":    "late_worker",
		"agent_path":            []string{"late_worker"},
		"is_orphan":             true,
		"step_index":            int64(1),
		"is_leaf":               true,
		"is_token_leaf":         false,
	})
}

func TestAgentTrajectoryViewEdgeCases(t *testing.T) {
	baseTime := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC).UnixMicro()
	// attributes renders a v_gen_ai_spans attributes column.
	attributes := func(kv map[string]string) string {
		raw, err := json.Marshal(kv)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	// makeSpan builds a v_gen_ai_spans row. A non-empty agent is declared as
	// gen_ai.agent.name in attributes; without one, gen_ai_agent_name falls
	// back to service_name as it does in v_gen_ai_spans.
	makeSpan := func(traceID, spanID, parentID string, service any, op, agent string, offsetMicros, inTokens int64) map[string]any {
		row := map[string]any{
			"start_time":            baseTime + offsetMicros,
			"end_time":              baseTime + offsetMicros + 1000,
			"duration_nano":         int64(1_000_000),
			"duration_ms":           float64(1.0),
			"trace_id":              traceID,
			"span_id":               spanID,
			"span_name":             op + " " + spanID,
			"span_kind":             int64(1),
			"status_code":           int64(1),
			"gen_ai_operation_name": op,
		}
		if service != nil {
			row["service_name"] = service
		}
		if parentID != "" {
			row["parent_span_id"] = parentID
		}
		if agent != "" {
			row["gen_ai_agent_name"] = agent
			row["attributes"] = attributes(map[string]string{"gen_ai.agent.name": agent})
		} else if service != nil {
			row["gen_ai_agent_name"] = service
		}
		if inTokens > 0 {
			row["gen_ai_usage_input_tokens"] = inTokens
		}
		return row
	}
	evalView := genAIAgentTrajectoryView
	genAIAgentTrajectoryView := func(t *testing.T, spans []map[string]any) []map[string]any {
		t.Helper()
		gotView := evalView(t, spans)
		gotTVF := genAIAgentTrajectoryTVF(t, spans,
			baseTime-96*int64(time.Hour/time.Microsecond),
			baseTime+96*int64(time.Hour/time.Microsecond),
			baseTime-96*int64(time.Hour/time.Microsecond),
			baseTime+96*int64(time.Hour/time.Microsecond),
		)
		if !reflect.DeepEqual(gotTVF, gotView) {
			t.Fatalf("tvf_gen_ai_agent_trajectory differed from v_gen_ai_agent_trajectory:\ngot TVF:  %#v\nwant view: %#v", gotTVF, gotView)
		}
		return gotView
	}

	t.Run("self_parented_span_and_descendant_excluded", func(t *testing.T) {
		spans := []map[string]any{
			makeSpan("t-self-loop", "s1", "s1", "svc", "invoke_agent", "agent-a", 0, 10),
			makeSpan("t-self-loop", "s2", "s1", "svc", "chat", "agent-a", 10, 10),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 0 {
			t.Fatalf("self-parented cycle rows = %d, want 0", len(got))
		}
	})

	t.Run("two_node_cycle_disconnected", func(t *testing.T) {
		spans := []map[string]any{
			makeSpan("t-cycle-2", "span-a", "span-b", "svc", "invoke_agent", "agent-a", 0, 10),
			makeSpan("t-cycle-2", "span-b", "span-a", "svc", "invoke_agent", "agent-b", 10, 10),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 0 {
			t.Fatalf("disconnected 2-node cycle rows = %d, want 0", len(got))
		}
	})

	t.Run("two_node_cycle_rooted", func(t *testing.T) {
		// Corrupted telemetry where span-r appears once as root and once with
		// parent span-b, creating a cycle span-r -> span-b -> span-r.
		spans := []map[string]any{
			makeSpan("t-cycle-2r", "span-r", "", "svc", "invoke_agent", "root", 0, 10),
			makeSpan("t-cycle-2r", "span-b", "span-r", "svc", "invoke_agent", "child", 10, 10),
			makeSpan("t-cycle-2r", "span-r", "span-b", "svc", "invoke_agent", "root", 20, 10),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 2 {
			t.Fatalf("rooted 2-node cycle rows = %d, want 2 (cycle stopped by visited_span_ids)", len(got))
		}
		if got[0]["depth"] != int64(0) || got[1]["depth"] != int64(1) {
			t.Errorf("depths = [%v, %v], want [0, 1]", got[0]["depth"], got[1]["depth"])
		}
	})

	t.Run("three_node_cycle_rooted", func(t *testing.T) {
		// span-r -> span-a -> span-b -> span-a (corrupted duplicate of span-a).
		spans := []map[string]any{
			makeSpan("t-cycle-3r", "span-r", "", "svc", "invoke_agent", "root", 0, 0),
			makeSpan("t-cycle-3r", "span-a", "span-r", "svc", "invoke_agent", "a", 10, 0),
			makeSpan("t-cycle-3r", "span-b", "span-a", "svc", "invoke_agent", "b", 20, 0),
			makeSpan("t-cycle-3r", "span-a", "span-b", "svc", "invoke_agent", "a", 30, 0),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 3 {
			t.Fatalf("rooted 3-node cycle rows = %d, want 3 (cycle stopped by visited_span_ids)", len(got))
		}
		requireCols(t, "span-b at depth 2", onlyRow(t, "span-b", got, "span_id", "span-b"), map[string]any{
			"depth":      int64(2),
			"agent_path": []string{"root", "a", "b"},
		})
	})

	t.Run("depth_cap_16", func(t *testing.T) {
		var spans []map[string]any
		for i := 0; i < 20; i++ {
			id := fmt.Sprintf("s%02d", i)
			parent := ""
			if i > 0 {
				parent = fmt.Sprintf("s%02d", i-1)
			}
			spans = append(spans, makeSpan("t-deep", id, parent, "svc", "invoke_agent", id, int64(i)*100, 1))
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 17 {
			t.Fatalf("20-level chain rows = %d, want 17 (depths 0..16)", len(got))
		}
		var maxDepth int64
		for _, r := range got {
			if d := r["depth"].(int64); d > maxDepth {
				maxDepth = d
			}
		}
		if maxDepth != 16 {
			t.Errorf("max depth = %d, want 16", maxDepth)
		}
		requireCols(t, "s16 at depth cap", onlyRow(t, "s16", got, "span_id", "s16"), map[string]any{
			"depth":        int64(16),
			"root_span_id": "s00",
			"step_index":   int64(17),
		})
	})

	t.Run("null_service_name_is_not_distinct_from", func(t *testing.T) {
		spans := []map[string]any{
			makeSpan("t-null-svc", "s1", "", nil, "invoke_agent", "root", 0, 50),
			makeSpan("t-null-svc", "s2", "s1", nil, "chat", "root", 10, 50),
			makeSpan("t-null-svc", "s3", "s1", "other-svc", "chat", "other", 20, 50),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 3 {
			t.Fatalf("null_service_name rows = %d, want 3", len(got))
		}
		requireCols(t, "s1 (nil service_name root)", onlyRow(t, "s1", got, "span_id", "s1"), map[string]any{
			"service_name":  nil,
			"depth":         int64(0),
			"is_orphan":     false,
			"is_leaf":       false,
			"is_token_leaf": false,
			"step_index":    int64(1),
		})
		requireCols(t, "s2 (nil service_name child)", onlyRow(t, "s2", got, "span_id", "s2"), map[string]any{
			"service_name":          nil,
			"depth":                 int64(1),
			"root_span_id":          "s1",
			"nearest_agent_span_id": "s1",
			"is_orphan":             false,
			"is_leaf":               true,
			"is_token_leaf":         true,
			"step_index":            int64(2),
		})
		requireCols(t, "s3 (different service_name does not join nil)", onlyRow(t, "s3", got, "span_id", "s3"), map[string]any{
			"service_name": "other-svc",
			"depth":        int64(0),
			"root_span_id": "s3",
			"is_orphan":    true,
			"step_index":   int64(1),
		})
	})

	t.Run("descendant_of_orphan_inherits_orphan_flag", func(t *testing.T) {
		spans := []map[string]any{
			makeSpan("t-orphan-tree", "o1", "missing-parent", "svc", "invoke_agent", "worker_a", 0, 100),
			makeSpan("t-orphan-tree", "o2", "o1", "svc", "invoke_agent", "worker_b", 10, 100),
			makeSpan("t-orphan-tree", "o3", "o2", "svc", "chat", "worker_b", 20, 100),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 3 {
			t.Fatalf("orphan tree rows = %d, want 3", len(got))
		}
		requireCols(t, "o1 (orphan root)", onlyRow(t, "o1", got, "span_id", "o1"), map[string]any{
			"depth":         int64(0),
			"root_span_id":  "o1",
			"is_orphan":     true,
			"is_leaf":       false,
			"is_token_leaf": false,
			"agent_path":    []string{"worker_a"},
		})
		requireCols(t, "o2 (orphan child)", onlyRow(t, "o2", got, "span_id", "o2"), map[string]any{
			"depth":                 int64(1),
			"root_span_id":          "o1",
			"nearest_agent_span_id": "o2",
			"nearest_agent_name":    "worker_b",
			"is_orphan":             true,
			"is_leaf":               false,
			"is_token_leaf":         false,
			"agent_path":            []string{"worker_a", "worker_b"},
		})
		requireCols(t, "o3 (orphan grandchild)", onlyRow(t, "o3", got, "span_id", "o3"), map[string]any{
			"depth":                 int64(2),
			"root_span_id":          "o1",
			"nearest_agent_span_id": "o2",
			"nearest_agent_name":    "worker_b",
			"is_orphan":             true,
			"is_leaf":               true,
			"is_token_leaf":         true,
			"agent_path":            []string{"worker_a", "worker_b"},
		})
	})

	t.Run("temporal_window_bounds", func(t *testing.T) {
		spans := []map[string]any{
			makeSpan("t-window", "root", "", "svc", "invoke_agent", "planner", 0, 0),
			// 25 hours after root -> outside +24h window -> becomes orphan root.
			makeSpan("t-window", "too-late", "root", "svc", "chat", "planner", int64(25*time.Hour/time.Microsecond), 10),
			// 2 hours before root -> outside -1h skew window -> becomes orphan root.
			makeSpan("t-window", "too-early", "root", "svc", "chat", "planner", -int64(2*time.Hour/time.Microsecond), 10),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 3 {
			t.Fatalf("temporal_window_bounds rows = %d, want 3", len(got))
		}
		requireCols(t, "too-late becomes orphan root", onlyRow(t, "too-late", got, "span_id", "too-late"), map[string]any{
			"depth":        int64(0),
			"root_span_id": "too-late",
			"is_orphan":    true,
		})
		requireCols(t, "too-early becomes orphan root", onlyRow(t, "too-early", got, "span_id", "too-early"), map[string]any{
			"depth":        int64(0),
			"root_span_id": "too-early",
			"is_orphan":    true,
		})
	})

	// gen_ai_agent_name names every span, because v_gen_ai_spans falls back to
	// service_name, so the agent columns read the declared agent name instead:
	// a chat or tool span that declares no agent keeps its agent's path and
	// nearest agent rather than adding the service name.
	t.Run("undeclared_children_inherit_the_agent", func(t *testing.T) {
		spans := []map[string]any{
			makeSpan("t-undeclared", "planner", "", "my-service", "invoke_agent", "planner", 0, 0),
			makeSpan("t-undeclared", "chat", "planner", "my-service", "chat", "", 10, 20),
			makeSpan("t-undeclared", "tool", "planner", "my-service", "execute_tool", "", 20, 0),
			makeSpan("t-undeclared", "researcher", "planner", "my-service", "invoke_agent", "researcher", 30, 0),
			makeSpan("t-undeclared", "research-chat", "researcher", "my-service", "chat", "", 40, 30),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 5 {
			t.Fatalf("rows = %d, want 5", len(got))
		}
		for _, id := range []string{"chat", "tool"} {
			requireCols(t, id+" under planner without an agent attribute", onlyRow(t, id, got, "span_id", id), map[string]any{
				"gen_ai_agent_name":     "my-service",
				"nearest_agent_span_id": "planner",
				"nearest_agent_name":    "planner",
				"agent_path":            []string{"planner"},
			})
		}
		requireCols(t, "research-chat under researcher without an agent attribute", onlyRow(t, "research-chat", got, "span_id", "research-chat"), map[string]any{
			"gen_ai_agent_name":     "my-service",
			"nearest_agent_span_id": "researcher",
			"nearest_agent_name":    "researcher",
			"agent_path":            []string{"planner", "researcher"},
		})
	})

	// Without an invoke_agent span, a root that declares no agent has no
	// nearest agent and an empty path, and so do its undeclared descendants,
	// until a span declares an agent name (gen_ai.agent.name, or else
	// gcp.vertex.agent.name) and becomes the nearest agent of its subtree.
	t.Run("declared_name_starts_an_agent_only_below_no_agent", func(t *testing.T) {
		vertexRoot := makeSpan("t-vertex", "vertex-root", "", "svc", "chat", "", 0, 0)
		vertexRoot["gen_ai_agent_name"] = "solo"
		vertexRoot["attributes"] = attributes(map[string]string{"gcp.vertex.agent.name": "solo"})
		spans := []map[string]any{
			makeSpan("t-no-agent", "root-chat", "", "svc", "chat", "", 0, 0),
			makeSpan("t-no-agent", "root-tool", "root-chat", "svc", "execute_tool", "", 10, 0),
			makeSpan("t-no-agent", "late-chat", "root-tool", "svc", "chat", "late", 20, 0),
			vertexRoot,
			makeSpan("t-vertex", "vertex-tool", "vertex-root", "svc", "execute_tool", "", 10, 0),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 5 {
			t.Fatalf("rows = %d, want 5", len(got))
		}
		for _, id := range []string{"root-chat", "root-tool"} {
			requireCols(t, id+" without any agent", onlyRow(t, id, got, "span_id", id), map[string]any{
				"gen_ai_agent_name":     "svc",
				"nearest_agent_span_id": nil,
				"nearest_agent_name":    nil,
				"agent_path":            []string{},
			})
		}
		requireCols(t, "late-chat declares the first agent", onlyRow(t, "late-chat", got, "span_id", "late-chat"), map[string]any{
			"nearest_agent_span_id": "late-chat",
			"nearest_agent_name":    "late",
			"agent_path":            []string{"late"},
		})
		requireCols(t, "vertex-root declares gcp.vertex.agent.name only", onlyRow(t, "vertex-root", got, "span_id", "vertex-root"), map[string]any{
			"nearest_agent_span_id": "vertex-root",
			"nearest_agent_name":    "solo",
			"agent_path":            []string{"solo"},
		})
		requireCols(t, "vertex-tool under vertex-root", onlyRow(t, "vertex-tool", got, "span_id", "vertex-tool"), map[string]any{
			"nearest_agent_span_id": "vertex-root",
			"nearest_agent_name":    "solo",
			"agent_path":            []string{"solo"},
		})
	})

	// A token count of 0 is reported, not missing, as in the rollup views: the
	// child is the token leaf and its parent is not. A child whose counts are
	// NULL is not a token leaf and leaves its parent one.
	t.Run("explicit_zero_token_child_is_the_token_leaf", func(t *testing.T) {
		zero := makeSpan("t-zero-tokens", "zero-chat", "agent", "svc", "chat", "", 10, 0)
		zero["gen_ai_usage_input_tokens"] = int64(0)
		zero["gen_ai_usage_output_tokens"] = int64(0)
		spans := []map[string]any{
			makeSpan("t-zero-tokens", "agent", "", "svc", "invoke_agent", "worker", 0, 25),
			zero,
			makeSpan("t-zero-tokens", "other-agent", "", "svc", "invoke_agent", "other", 20, 5),
			makeSpan("t-zero-tokens", "no-tokens", "other-agent", "svc", "execute_tool", "", 30, 0),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 4 {
			t.Fatalf("rows = %d, want 4", len(got))
		}
		requireCols(t, "zero-chat reports 0 tokens", onlyRow(t, "zero-chat", got, "span_id", "zero-chat"), map[string]any{
			"gen_ai_usage_input_tokens":  int64(0),
			"gen_ai_usage_output_tokens": int64(0),
			"is_token_leaf":              true,
		})
		requireCols(t, "agent is the parent of a 0-token child", onlyRow(t, "agent", got, "span_id", "agent"), map[string]any{
			"gen_ai_usage_input_tokens": int64(25),
			"is_token_leaf":             false,
		})
		requireCols(t, "no-tokens reports no tokens", onlyRow(t, "no-tokens", got, "span_id", "no-tokens"), map[string]any{
			"gen_ai_usage_input_tokens": nil,
			"is_token_leaf":             false,
		})
		requireCols(t, "other-agent has only a child without tokens", onlyRow(t, "other-agent", got, "span_id", "other-agent"), map[string]any{
			"gen_ai_usage_input_tokens": int64(5),
			"is_token_leaf":             true,
		})
	})

	t.Run("duplicate_span_id_with_different_name_canonicalized_without_child_fanout", func(t *testing.T) {
		// Two rows for root "p" with different span_name survive otel_spans_dedup;
		// canonicalization in spans picks the earlier/longer/alphabetically first
		// row so child "c" is emitted once rather than fanned out twice.
		rootLaterName := makeSpan("t-dup-parent", "p", "", "svc", "invoke_agent", "planner", 0, 100)
		rootLaterName["span_name"] = "invoke_agent z-name"
		rootEarlierName := makeSpan("t-dup-parent", "p", "", "svc", "invoke_agent", "planner", 0, 100)
		rootEarlierName["span_name"] = "invoke_agent a-name"
		child := makeSpan("t-dup-parent", "c", "p", "svc", "chat", "planner", 10, 100)

		got := genAIAgentTrajectoryView(t, []map[string]any{rootLaterName, rootEarlierName, child})
		if len(got) != 2 {
			t.Fatalf("duplicate parent trajectory rows = %d, want 2 (1 root + 1 child)", len(got))
		}
		requireCols(t, "canonical root p", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"span_name":     "invoke_agent a-name",
			"depth":         int64(0),
			"step_index":    int64(1),
			"is_leaf":       false,
			"is_token_leaf": false,
		})
		requireCols(t, "single child c", onlyRow(t, "c", got, "span_id", "c"), map[string]any{
			"parent_span_id":            "p",
			"depth":                     int64(1),
			"step_index":                int64(2),
			"is_leaf":                   true,
			"is_token_leaf":             true,
			"gen_ai_usage_input_tokens": int64(100),
		})
	})

	t.Run("reasoning_only_leaf_is_token_leaf", func(t *testing.T) {
		parent := makeSpan("t-reasoning-only", "p", "", "svc", "invoke_agent", "planner", 0, 0)
		parent["gen_ai_usage_reasoning_tokens"] = int64(7)
		child := makeSpan("t-reasoning-only", "c", "p", "svc", "chat", "planner", 10, 0)
		child["gen_ai_usage_reasoning_tokens"] = int64(7)

		got := genAIAgentTrajectoryView(t, []map[string]any{parent, child})
		if len(got) != 2 {
			t.Fatalf("reasoning_only_leaf rows = %d, want 2", len(got))
		}
		requireCols(t, "parent with reasoning-only child", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"gen_ai_usage_reasoning_tokens": int64(7),
			"is_token_leaf":                 false,
		})
		requireCols(t, "reasoning-only leaf child", onlyRow(t, "c", got, "span_id", "c"), map[string]any{
			"gen_ai_usage_reasoning_tokens": int64(7),
			"is_token_leaf":                 true,
		})
	})

	t.Run("tokenless_intermediate_span_suppresses_ancestor_is_token_leaf", func(t *testing.T) {
		root := makeSpan("t-tokenless-mid", "r", "", "svc", "invoke_agent", "planner", 0, 100)
		tool := makeSpan("t-tokenless-mid", "tool", "r", "svc", "execute_tool", "", 10, 0)
		chat := makeSpan("t-tokenless-mid", "chat", "tool", "svc", "chat", "", 20, 100)

		got := genAIAgentTrajectoryView(t, []map[string]any{root, tool, chat})
		if len(got) != 3 {
			t.Fatalf("tokenless_intermediate_span rows = %d, want 3", len(got))
		}
		requireCols(t, "root suppressed across tokenless intermediate", onlyRow(t, "r", got, "span_id", "r"), map[string]any{
			"gen_ai_usage_input_tokens": int64(100),
			"is_token_leaf":             false,
		})
		requireCols(t, "tokenless intermediate tool", onlyRow(t, "tool", got, "span_id", "tool"), map[string]any{
			"gen_ai_usage_input_tokens": nil,
			"is_token_leaf":             false,
		})
		requireCols(t, "grandchild chat is sole token leaf", onlyRow(t, "chat", got, "span_id", "chat"), map[string]any{
			"gen_ai_usage_input_tokens": int64(100),
			"is_token_leaf":             true,
		})
	})

	t.Run("depth_cap_18_node_rollup_chain_retains_depth_16_token_leaf", func(t *testing.T) {
		var spans []map[string]any
		for i := 0; i < 18; i++ {
			id := fmt.Sprintf("a%02d", i)
			parent := ""
			if i > 0 {
				parent = fmt.Sprintf("a%02d", i-1)
			}
			s := makeSpan("t-deep-rollup", id, parent, "svc", "invoke_agent", id, int64(i)*100, 100)
			s["gen_ai_usage_output_tokens"] = int64(40)
			s["gen_ai_usage_reasoning_tokens"] = int64(10)
			spans = append(spans, s)
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 17 {
			t.Fatalf("18-node rollup chain rows = %d, want 17 (depths 0..16)", len(got))
		}
		var sumIn, sumOut, sumReas int64
		for i := 0; i <= 16; i++ {
			id := fmt.Sprintf("a%02d", i)
			row := onlyRow(t, id, got, "span_id", id)
			wantTokenLeaf := i == 16
			requireCols(t, id, row, map[string]any{
				"depth":         int64(i),
				"is_token_leaf": wantTokenLeaf,
			})
			if row["is_token_leaf"] == true {
				if v, ok := colInt(row, "gen_ai_usage_input_tokens"); ok {
					sumIn += v
				}
				if v, ok := colInt(row, "gen_ai_usage_output_tokens"); ok {
					sumOut += v
				}
				if v, ok := colInt(row, "gen_ai_usage_reasoning_tokens"); ok {
					sumReas += v
				}
			}
		}
		if sumIn != 100 || sumOut != 40 || sumReas != 10 {
			t.Fatalf("token leaf sums = (%d, %d, %d), want (100, 40, 10)", sumIn, sumOut, sumReas)
		}
	})

	t.Run("mixed_token_family_parent_input_child_reasoning_preserves_both", func(t *testing.T) {
		parent := makeSpan("t-mixed-family", "p", "", "svc", "invoke_agent", "planner", 0, 100)
		delete(parent, "gen_ai_usage_output_tokens")
		child := makeSpan("t-mixed-family", "c", "p", "svc", "chat", "planner", 10, 0)
		child["gen_ai_usage_reasoning_tokens"] = int64(7)

		got := genAIAgentTrajectoryView(t, []map[string]any{parent, child})
		if len(got) != 2 {
			t.Fatalf("mixed_token_family rows = %d, want 2", len(got))
		}
		requireCols(t, "parent p with input_tokens only", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"gen_ai_usage_input_tokens":     int64(100),
			"gen_ai_usage_output_tokens":    nil,
			"gen_ai_usage_reasoning_tokens": nil,
			"is_token_leaf":                 true,
		})
		requireCols(t, "child c with reasoning_tokens only", onlyRow(t, "c", got, "span_id", "c"), map[string]any{
			"gen_ai_usage_input_tokens":     nil,
			"gen_ai_usage_output_tokens":    nil,
			"gen_ai_usage_reasoning_tokens": int64(7),
			"is_token_leaf":                 true,
		})
		var sumIn, sumOut, sumReas int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				if v, ok := colInt(row, "gen_ai_usage_input_tokens"); ok {
					sumIn += v
				}
				if v, ok := colInt(row, "gen_ai_usage_output_tokens"); ok {
					sumOut += v
				}
				if v, ok := colInt(row, "gen_ai_usage_reasoning_tokens"); ok {
					sumReas += v
				}
			}
		}
		if sumIn != 100 || sumOut != 0 || sumReas != 7 {
			t.Fatalf("mixed token family leaf sums = (%d, %d, %d), want (100, 0, 7)", sumIn, sumOut, sumReas)
		}
	})

	t.Run("partial_token_family_overlap_suppresses_covered_families_and_retains_uncovered", func(t *testing.T) {
		parent := makeSpan("t-partial-overlap", "p", "", "svc", "chat", "planner", 0, 100)
		parent["gen_ai_usage_output_tokens"] = int64(40)
		parent["gen_ai_usage_reasoning_tokens"] = int64(7)
		child := makeSpan("t-partial-overlap", "c", "p", "svc", "chat", "planner", 10, 100)
		child["gen_ai_usage_output_tokens"] = int64(40)

		got := genAIAgentTrajectoryView(t, []map[string]any{parent, child})
		if len(got) != 2 {
			t.Fatalf("partial_token_family_overlap rows = %d, want 2", len(got))
		}
		requireCols(t, "parent p retains only uncovered reasoning_tokens", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"gen_ai_usage_input_tokens":     nil,
			"gen_ai_usage_output_tokens":    nil,
			"gen_ai_usage_reasoning_tokens": int64(7),
			"is_token_leaf":                 true,
		})
		requireCols(t, "child c retains input and output tokens", onlyRow(t, "c", got, "span_id", "c"), map[string]any{
			"gen_ai_usage_input_tokens":     int64(100),
			"gen_ai_usage_output_tokens":    int64(40),
			"gen_ai_usage_reasoning_tokens": nil,
			"is_token_leaf":                 true,
		})
		var sumIn, sumOut, sumReas int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
				sumOut += intOrZero(row, "gen_ai_usage_output_tokens")
				sumReas += intOrZero(row, "gen_ai_usage_reasoning_tokens")
			}
		}
		if sumIn != 100 || sumOut != 40 || sumReas != 7 {
			t.Fatalf("partial overlap leaf sums = (%d, %d, %d), want (100, 40, 7)", sumIn, sumOut, sumReas)
		}
	})

	t.Run("split_token_families_across_multiple_children_suppresses_parent", func(t *testing.T) {
		parent := makeSpan("t-split-children", "p", "", "svc", "invoke_agent", "planner", 0, 100)
		parent["gen_ai_usage_output_tokens"] = int64(40)
		childIn := makeSpan("t-split-children", "c1", "p", "svc", "chat", "planner", 10, 100)
		childOut := makeSpan("t-split-children", "c2", "p", "svc", "chat", "planner", 20, 0)
		childOut["gen_ai_usage_output_tokens"] = int64(40)

		got := genAIAgentTrajectoryView(t, []map[string]any{parent, childIn, childOut})
		if len(got) != 3 {
			t.Fatalf("split_token_families rows = %d, want 3", len(got))
		}
		requireCols(t, "parent p covered across c1 and c2", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"gen_ai_usage_input_tokens":  int64(100),
			"gen_ai_usage_output_tokens": int64(40),
			"is_token_leaf":              false,
		})
		requireCols(t, "child c1 input leaf", onlyRow(t, "c1", got, "span_id", "c1"), map[string]any{
			"gen_ai_usage_input_tokens": int64(100),
			"is_token_leaf":             true,
		})
		requireCols(t, "child c2 output leaf", onlyRow(t, "c2", got, "span_id", "c2"), map[string]any{
			"gen_ai_usage_output_tokens": int64(40),
			"is_token_leaf":              true,
		})
		var sumIn, sumOut, sumReas int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
				sumOut += intOrZero(row, "gen_ai_usage_output_tokens")
				sumReas += intOrZero(row, "gen_ai_usage_reasoning_tokens")
			}
		}
		if sumIn != 100 || sumOut != 40 || sumReas != 0 {
			t.Fatalf("split children leaf sums = (%d, %d, %d), want (100, 40, 0)", sumIn, sumOut, sumReas)
		}
	})

	t.Run("depth_cap_18_node_chain_with_emitted_orphan_child_suppresses_depth_16", func(t *testing.T) {
		var spans []map[string]any
		for i := 0; i <= 16; i++ {
			id := fmt.Sprintf("s%02d", i)
			parent := ""
			if i > 0 {
				parent = fmt.Sprintf("s%02d", i-1)
			}
			spans = append(spans, makeSpan("t-deep-orphan-child", id, parent, "svc", "invoke_agent", id, int64(i)*1_000_000, 100))
		}
		// s17 is a child of s16 starting 25 hours after s00, so it is outside
		// s16's [-1h, +24h] window and emitted as an orphan root at depth 0.
		spans = append(spans, makeSpan("t-deep-orphan-child", "s17", "s16", "svc", "chat", "s17", int64(25*time.Hour/time.Microsecond), 100))

		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 18 {
			t.Fatalf("18-node chain with out-of-window s17 rows = %d, want 18", len(got))
		}
		requireCols(t, "s16 suppressed by emitted orphan child s17", onlyRow(t, "s16", got, "span_id", "s16"), map[string]any{
			"depth":         int64(16),
			"is_token_leaf": false,
		})
		requireCols(t, "s17 emitted as orphan root and sole token leaf", onlyRow(t, "s17", got, "span_id", "s17"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("time_window_broken_cycle_retains_token_leaf", func(t *testing.T) {
		// a starts at 10:00 with parent b (12:00, outside a's [-24h, +1h]
		// parent window), so a is an orphan root at depth 0 and b is emitted as
		// a's child at depth 1. The cycle edge a.parent_span_id = b must not
		// suppress b.
		spanA := makeSpan("t-window-cycle", "a", "b", "svc", "invoke_agent", "agent-a", 0, 100)
		spanB := makeSpan("t-window-cycle", "b", "a", "svc", "invoke_agent", "agent-b", int64(2*time.Hour/time.Microsecond), 100)

		got := genAIAgentTrajectoryView(t, []map[string]any{spanA, spanB})
		if len(got) != 2 {
			t.Fatalf("time_window_broken_cycle rows = %d, want 2", len(got))
		}
		requireCols(t, "a (orphan root suppressed by descendant b)", onlyRow(t, "a", got, "span_id", "a"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": false,
		})
		requireCols(t, "b (depth 1 child retained as token leaf)", onlyRow(t, "b", got, "span_id", "b"), map[string]any{
			"depth":         int64(1),
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("time_window_broken_cycle token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("acyclic_earlier_child_of_orphan_parent_suppresses_parent", func(t *testing.T) {
		// p is an orphan root at +0h (its parent "missing" is not exported), and
		// c is an acyclic child of p whose clock was skewed to -2h (outside the
		// [-1h, +24h] child window, so c is also emitted as an orphan root).
		// Because there is no reverse path from p to c, c covers p even though
		// p.is_orphan is true and c.start_time < p.start_time.
		parent := makeSpan("t-orphan-early-child", "p", "missing", "svc", "invoke_agent", "planner", 0, 100)
		child := makeSpan("t-orphan-early-child", "c", "p", "svc", "chat", "planner", -int64(2*time.Hour/time.Microsecond), 100)

		got := genAIAgentTrajectoryView(t, []map[string]any{parent, child})
		if len(got) != 2 {
			t.Fatalf("acyclic_earlier_child_of_orphan_parent rows = %d, want 2", len(got))
		}
		requireCols(t, "orphan parent p suppressed by acyclic earlier child c", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": false,
		})
		requireCols(t, "earlier child c is sole token leaf", onlyRow(t, "c", got, "span_id", "c"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("acyclic_earlier_child_of_orphan_parent token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("orphan_rooted_depth_16_chain_with_earlier_emitted_child_suppresses_depth_16", func(t *testing.T) {
		// 17-node orphan-rooted chain s00..s16 (s00 names "missing" as parent, so
		// is_orphan = true is inherited by s00..s16) plus child s17 of s16 at
		// s16.start_time - 2h (outside s16's [-1h, +24h] child window, so s17 is
		// emitted as an orphan root at depth 0). Because there is no cycle, s17
		// covers s16..s00 and is the sole token leaf.
		var spans []map[string]any
		for i := 0; i <= 16; i++ {
			id := fmt.Sprintf("s%02d", i)
			parent := "missing"
			if i > 0 {
				parent = fmt.Sprintf("s%02d", i-1)
			}
			spans = append(spans, makeSpan("t-orphan-deep-early-child", id, parent, "svc", "invoke_agent", id, int64(i)*1_000_000, 100))
		}
		s16Offset := int64(16) * 1_000_000
		spans = append(spans, makeSpan("t-orphan-deep-early-child", "s17", "s16", "svc", "chat", "s17", s16Offset-int64(2*time.Hour/time.Microsecond), 100))

		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 18 {
			t.Fatalf("orphan_rooted_depth_16_chain_with_earlier_emitted_child rows = %d, want 18", len(got))
		}
		requireCols(t, "s16 in orphan tree suppressed by earlier emitted child s17", onlyRow(t, "s16", got, "span_id", "s16"), map[string]any{
			"depth":         int64(16),
			"is_orphan":     true,
			"is_token_leaf": false,
		})
		requireCols(t, "s17 emitted as orphan root and sole token leaf", onlyRow(t, "s17", got, "span_id", "s17"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("orphan_rooted_depth_16_chain_with_earlier_emitted_child token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("tokenless_intermediate_span_across_parent_to_tool_window_break_suppresses_parent", func(t *testing.T) {
		// p (+0h, 100 tokens) -> tool (+25h, NULL tokens, outside p's +24h child
		// window so tool is emitted as an orphan root at depth 0) -> c (+25h01m,
		// 100 tokens, emitted at depth 1 under tool). emitted_ancestors walks
		// c -> tool -> p across both trajectory segments so c suppresses p.
		parent := makeSpan("t-window-break-p-tool", "p", "", "svc", "invoke_agent", "planner", 0, 100)
		toolOffset := int64(25 * time.Hour / time.Microsecond)
		tool := makeSpan("t-window-break-p-tool", "tool", "p", "svc", "execute_tool", "", toolOffset, 0)
		child := makeSpan("t-window-break-p-tool", "c", "tool", "svc", "chat", "planner", toolOffset+int64(time.Minute/time.Microsecond), 100)

		got := genAIAgentTrajectoryView(t, []map[string]any{parent, tool, child})
		if len(got) != 3 {
			t.Fatalf("tokenless_intermediate_span_across_parent_to_tool_window_break rows = %d, want 3", len(got))
		}
		requireCols(t, "root p suppressed across window break and tokenless tool", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     false,
			"is_token_leaf": false,
		})
		requireCols(t, "tokenless tool orphan root", onlyRow(t, "tool", got, "span_id", "tool"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": false,
		})
		requireCols(t, "child c is sole token leaf", onlyRow(t, "c", got, "span_id", "c"), map[string]any{
			"depth":         int64(1),
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("tokenless_intermediate_span_across_parent_to_tool_window_break token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("tokenless_intermediate_span_across_tool_to_child_window_break_suppresses_parent", func(t *testing.T) {
		// p (+0h, 100 tokens) -> tool (+1m, NULL tokens, emitted at depth 1 under
		// p) -> c (+26h, 100 tokens, outside tool's +24h child window so c is
		// emitted as an orphan root at depth 0). emitted_ancestors walks
		// c -> tool -> p so c suppresses p.
		parent := makeSpan("t-window-break-tool-c", "p", "", "svc", "invoke_agent", "planner", 0, 100)
		tool := makeSpan("t-window-break-tool-c", "tool", "p", "svc", "execute_tool", "", int64(time.Minute/time.Microsecond), 0)
		child := makeSpan("t-window-break-tool-c", "c", "tool", "svc", "chat", "planner", int64(26*time.Hour/time.Microsecond), 100)

		got := genAIAgentTrajectoryView(t, []map[string]any{parent, tool, child})
		if len(got) != 3 {
			t.Fatalf("tokenless_intermediate_span_across_tool_to_child_window_break rows = %d, want 3", len(got))
		}
		requireCols(t, "root p suppressed across tokenless tool and window break", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     false,
			"is_token_leaf": false,
		})
		requireCols(t, "tokenless tool at depth 1", onlyRow(t, "tool", got, "span_id", "tool"), map[string]any{
			"depth":         int64(1),
			"is_orphan":     false,
			"is_token_leaf": false,
		})
		requireCols(t, "child c orphan root is sole token leaf", onlyRow(t, "c", got, "span_id", "c"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("tokenless_intermediate_span_across_tool_to_child_window_break token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("four_node_time_window_broken_cycle_retains_token_leaf", func(t *testing.T) {
		// 4-node cycle across +1.5h steps:
		// a(0h, parent=b) <- b(+1.5h, parent=c) <- c(+3.0h, parent=d) <- d(+4.5h, parent=a).
		// a, b, and c each see their parent +1.5h in the future (outside [-24h, +1h]),
		// so they are emitted as orphan roots at depth 0; d(+4.5h) sees parent a(0h)
		// at -4.5h (inside [-24h, +1h]), so d is emitted at depth 1 under a.
		// Mutual-reachability tie-breaking retains only d (+4.5h) as is_token_leaf = true.
		step := int64(90 * time.Minute / time.Microsecond)
		spans := []map[string]any{
			makeSpan("t-cycle-4-window", "a", "b", "svc", "invoke_agent", "agent-a", 0, 100),
			makeSpan("t-cycle-4-window", "b", "c", "svc", "invoke_agent", "agent-b", step, 100),
			makeSpan("t-cycle-4-window", "c", "d", "svc", "invoke_agent", "agent-c", 2*step, 100),
			makeSpan("t-cycle-4-window", "d", "a", "svc", "invoke_agent", "agent-d", 3*step, 100),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 4 {
			t.Fatalf("four_node_time_window_broken_cycle rows = %d, want 4", len(got))
		}
		for _, id := range []string{"a", "b", "c"} {
			requireCols(t, id+" suppressed in 4-node broken cycle", onlyRow(t, id, got, "span_id", id), map[string]any{
				"depth":         int64(0),
				"is_orphan":     true,
				"is_token_leaf": false,
			})
		}
		requireCols(t, "d retained as sole token leaf in 4-node broken cycle", onlyRow(t, "d", got, "span_id", "d"), map[string]any{
			"depth":         int64(1),
			"root_span_id":  "a",
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("four_node_time_window_broken_cycle token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("two_node_25h_broken_cycle_retains_token_leaf", func(t *testing.T) {
		// a(0h, parent=b) and b(+25h, parent=a): both edges are outside [-24h, +1h],
		// so both a and b are emitted as orphan roots at depth 0. Mutual reachability
		// across segments retains b (+25h) as the sole token leaf.
		spans := []map[string]any{
			makeSpan("t-cycle-2-25h", "a", "b", "svc", "invoke_agent", "agent-a", 0, 100),
			makeSpan("t-cycle-2-25h", "b", "a", "svc", "invoke_agent", "agent-b", int64(25*time.Hour/time.Microsecond), 100),
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 2 {
			t.Fatalf("two_node_25h_broken_cycle rows = %d, want 2", len(got))
		}
		requireCols(t, "a suppressed by later cycle peer b", onlyRow(t, "a", got, "span_id", "a"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": false,
		})
		requireCols(t, "b retained as sole token leaf", onlyRow(t, "b", got, "span_id", "b"), map[string]any{
			"depth":         int64(0),
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("two_node_25h_broken_cycle token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("two_segment_33_node_chain_suppresses_root_across_32_hops", func(t *testing.T) {
		// Segment 1: s00..s15 at 0h..+15s (depths 0..15, s00 reports 100 tokens).
		// Segment 2: s16..s32 at +25h..+25h16s (s16 has parent s15 across a +25h
		// gap so s16 is an orphan root at depth 0, and s32 at depth 16 is 32 hops
		// below s00 and reports 100 tokens).
		var spans []map[string]any
		for i := 0; i <= 15; i++ {
			id := fmt.Sprintf("s%02d", i)
			parent := ""
			if i > 0 {
				parent = fmt.Sprintf("s%02d", i-1)
			}
			tok := int64(0)
			if i == 0 {
				tok = 100
			}
			spans = append(spans, makeSpan("t-33-node-two-seg", id, parent, "svc", "invoke_agent", id, int64(i)*1_000_000, tok))
		}
		seg2Base := int64(25 * time.Hour / time.Microsecond)
		for i := 16; i <= 32; i++ {
			id := fmt.Sprintf("s%02d", i)
			parent := fmt.Sprintf("s%02d", i-1)
			tok := int64(0)
			if i == 32 {
				tok = 100
			}
			spans = append(spans, makeSpan("t-33-node-two-seg", id, parent, "svc", "invoke_agent", id, seg2Base+int64(i-16)*1_000_000, tok))
		}
		got := genAIAgentTrajectoryView(t, spans)
		if len(got) != 33 {
			t.Fatalf("two_segment_33_node_chain rows = %d, want 33", len(got))
		}
		requireCols(t, "s00 suppressed by 32-hop descendant s32", onlyRow(t, "s00", got, "span_id", "s00"), map[string]any{
			"depth":         int64(0),
			"root_span_id":  "s00",
			"is_orphan":     false,
			"is_token_leaf": false,
		})
		requireCols(t, "s32 at depth 16 in second segment is sole token leaf", onlyRow(t, "s32", got, "span_id", "s32"), map[string]any{
			"depth":         int64(16),
			"root_span_id":  "s16",
			"is_orphan":     true,
			"is_token_leaf": true,
		})
		var sumIn int64
		for _, row := range got {
			if row["is_token_leaf"] == true {
				sumIn += intOrZero(row, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 100 {
			t.Fatalf("two_segment_33_node_chain token leaf sum = %d, want 100", sumIn)
		}
	})

	t.Run("non_emitted_intermediate_parent_s17_blocks_emitted_ancestors", func(t *testing.T) {
		// Regression for P1-3: s00..s17 are 1 second apart (so s17 is at depth 17
		// from root s00 and is NOT emitted in trajectory), while s18(parent=s17)
		// starts 2 hours BEFORE s17 (so s17 is +2h after s18, outside s18's
		// [-24h, +1h] parent window, making s18 an emitted orphan segment root at
		// depth 0). Because s17 is not emitted in trajectory, emitted_ancestors
		// cannot step from s18 through s17 to s16..s00; both s16 and s18 remain
		// is_token_leaf = true with combined token leaf sum = 200.
		var spans []map[string]any
		for i := 0; i <= 17; i++ {
			id := fmt.Sprintf("s%02d", i)
			parent := ""
			if i > 0 {
				parent = fmt.Sprintf("s%02d", i-1)
			}
			inTok := int64(0)
			if i == 16 {
				inTok = 100
			}
			spans = append(spans, makeSpan("t-gap-s17", id, parent, "svc", "invoke_agent", id, int64(i)*int64(time.Second/time.Microsecond), inTok))
		}
		// s18 has parent s17, but starts 2 hours before s00 (outside [-24h, +1h] for s18->s17).
		spans = append(spans, makeSpan("t-gap-s17", "s18", "s17", "svc", "invoke_agent", "s18", -2*int64(time.Hour/time.Microsecond), 100))

		got := genAIAgentTrajectoryView(t, spans)
		// Emitted rows: s00..s16 (17 rows) + s18 (1 row) = 18 rows (s17 excluded at depth 17).
		if len(got) != 18 {
			t.Fatalf("t-gap-s17 emitted rows = %d, want 18", len(got))
		}
		requireCols(t, "s16 remains token leaf across non-emitted s17", onlyRow(t, "s16", got, "span_id", "s16"), map[string]any{
			"depth":                     int64(16),
			"root_span_id":              "s00",
			"is_orphan":                 false,
			"is_token_leaf":             true,
			"gen_ai_usage_input_tokens": int64(100),
		})
		requireCols(t, "s18 orphan root after non-emitted s17", onlyRow(t, "s18", got, "span_id", "s18"), map[string]any{
			"depth":                     int64(0),
			"root_span_id":              "s18",
			"is_orphan":                 true,
			"is_token_leaf":             true,
			"gen_ai_usage_input_tokens": int64(100),
		})
		var sumIn int64
		for _, r := range got {
			if r["is_token_leaf"] == true {
				sumIn += intOrZero(r, "gen_ai_usage_input_tokens")
			}
		}
		if sumIn != 200 {
			t.Fatalf("t-gap-s17 token leaf sum = %d, want 200", sumIn)
		}
	})

	t.Run("agent_op_with_null_resolved_agent_name_does_not_fall_back_to_declared_ancestor", func(t *testing.T) {
		// Regression for P2-3: root p has service_name = NULL, op = "chat",
		// declared_agent_name = "planner"; child c has service_name = NULL,
		// op = "invoke_agent", and no declared_agent_name (so c's resolved_agent_name
		// is NULL). Both view and TVF must select c for BOTH nearest_agent_span_id
		// ("c") and nearest_agent_name (NULL), never mixing span_id="c" with p's
		// declared name "planner".
		spans := []map[string]any{
			makeSpan("t-null-agent-op", "p", "", nil, "chat", "planner", 0, 10),
			makeSpan("t-null-agent-op", "c", "p", nil, "invoke_agent", "", 100, 10),
		}
		got := genAIAgentTrajectoryView(t, spans)
		requireCols(t, "root p with declared agent", onlyRow(t, "p", got, "span_id", "p"), map[string]any{
			"nearest_agent_span_id": "p",
			"nearest_agent_name":    "planner",
		})
		requireCols(t, "child c invoke_agent with NULL name", onlyRow(t, "c", got, "span_id", "c"), map[string]any{
			"nearest_agent_span_id": "c",
			"nearest_agent_name":    nil,
		})
	})

	t.Run("agent_op_with_explicit_empty_string_agent_name_preserves_empty_string", func(t *testing.T) {
		root := makeSpan("t-empty-agent-op", "p", "", nil, "chat", "planner", 0, 10)
		// Child c sets gen_ai.agent.name = "" explicitly (non-NULL empty declared_agent_name).
		c := makeSpan("t-empty-agent-op", "c", "p", nil, "invoke_agent", "", 100, 10)
		c["attributes"] = attributes(map[string]string{"gen_ai.agent.name": ""})
		// Child d has NULL declared_agent_name and explicit gen_ai_agent_name = "".
		d := makeSpan("t-empty-agent-op", "d", "p", nil, "invoke_agent", "", 200, 10)
		d["gen_ai_agent_name"] = ""

		got := genAIAgentTrajectoryView(t, []map[string]any{root, c, d})
		for _, id := range []string{"c", "d"} {
			row := onlyRow(t, id, got, "span_id", id)
			requireCols(t, id+" preserves explicit empty string nearest_agent_name", row, map[string]any{
				"nearest_agent_span_id": id,
				"nearest_agent_name":    "",
			})
			if v, exists := row["nearest_agent_name"]; !exists || v == nil {
				t.Fatalf("%s nearest_agent_name = %#v (exists=%t), want non-nil empty string", id, v, exists)
			}
		}
	})
}

func TestAgentTrajectoryTVFTiledWindowSemantics(t *testing.T) {
	hourMicros := int64(time.Hour / time.Microsecond)
	t0 := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC).UnixMicro()
	t1 := t0 + hourMicros
	t2 := t1 + hourMicros

	attrsJSON := func(agent string) string {
		raw, err := json.Marshal(map[string]string{"gen_ai.agent.name": agent})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	makeSpanAt := func(traceID, spanID, parentID, op, agent string, startMicros, inTokens int64) map[string]any {
		row := map[string]any{
			"start_time":            startMicros,
			"end_time":              startMicros + 1000,
			"duration_nano":         int64(1_000_000),
			"duration_ms":           float64(1.0),
			"trace_id":              traceID,
			"span_id":               spanID,
			"span_name":             op + " " + spanID,
			"span_kind":             int64(1),
			"status_code":           int64(1),
			"service_name":          "tiled-svc",
			"gen_ai_operation_name": op,
			"gen_ai_agent_name":     agent,
			"attributes":            attrsJSON(agent),
		}
		if parentID != "" {
			row["parent_span_id"] = parentID
		}
		if inTokens > 0 {
			row["gen_ai_usage_input_tokens"] = inTokens
		}
		return row
	}

	// 1. Boundary span at start_time == t1 is emitted only in [t1, t2), never in [t0, t1).
	// 2. Cross-window trace: root parent at t1 - 1s (in [t0, t1), 250 tokens) ->
	//    tokenless tool at t1 - 500ms (in [t0, t1)) ->
	//    worker child at t1 + 1s (in [t1, t2), 250 tokens).
	//    When queried with a shared enclosing context horizon [ctxStart, ctxEnd),
	//    tvf_gen_ai_agent_trajectory reconstructs the full trace before filtering
	//    emitted rows to [start_ts, end_ts).
	spans := []map[string]any{
		makeSpanAt("t-boundary", "boundary-span", "", "chat", "planner", t1, 40),
		makeSpanAt("t-cross", "cross-parent", "", "invoke_agent", "planner", t1-int64(time.Second/time.Microsecond), 250),
		makeSpanAt("t-cross", "cross-tool", "cross-parent", "execute_tool", "planner", t1-int64(500*time.Millisecond/time.Microsecond), 0),
		makeSpanAt("t-cross", "cross-child", "cross-tool", "invoke_agent", "worker", t1+int64(time.Second/time.Microsecond), 250),
	}

	ctxStart := t0 - 24*hourMicros
	ctxEnd := t2 + hourMicros
	win1 := genAIAgentTrajectoryTVF(t, spans, t0, t1, ctxStart, ctxEnd)
	win2 := genAIAgentTrajectoryTVF(t, spans, t1, t2, ctxStart, ctxEnd)

	if len(win1) != 2 {
		t.Fatalf("[t0, t1) rows = %d, want 2 (cross-parent and cross-tool); got %#v", len(win1), win1)
	}
	if len(win2) != 2 {
		t.Fatalf("[t1, t2) rows = %d, want 2 (boundary-span and cross-child); got %#v", len(win2), win2)
	}

	requireCols(t, "cross-parent in [t0, t1)", onlyRow(t, "cross-parent", win1, "span_id", "cross-parent"), map[string]any{
		"depth":         int64(0),
		"root_span_id":  "cross-parent",
		"is_orphan":     false,
		"step_index":    int64(1),
		"is_leaf":       false,
		"is_token_leaf": false,
		"agent_path":    []string{"planner"},
	})
	requireCols(t, "cross-tool in [t0, t1)", onlyRow(t, "cross-tool", win1, "span_id", "cross-tool"), map[string]any{
		"depth":         int64(1),
		"root_span_id":  "cross-parent",
		"is_orphan":     false,
		"step_index":    int64(2),
		"is_leaf":       false,
		"is_token_leaf": false,
		"agent_path":    []string{"planner"},
	})
	requireCols(t, "boundary-span in [t1, t2)", onlyRow(t, "boundary-span", win2, "span_id", "boundary-span"), map[string]any{
		"start_time":    t1,
		"depth":         int64(0),
		"is_orphan":     false,
		"step_index":    int64(1),
		"is_leaf":       true,
		"is_token_leaf": true,
	})
	requireCols(t, "cross-child in [t1, t2)", onlyRow(t, "cross-child", win2, "span_id", "cross-child"), map[string]any{
		"depth":                 int64(2),
		"root_span_id":          "cross-parent",
		"nearest_agent_span_id": "cross-child",
		"nearest_agent_name":    "worker",
		"is_orphan":             false,
		"step_index":            int64(3),
		"is_leaf":               true,
		"is_token_leaf":         true,
		"agent_path":            []string{"planner", "worker"},
	})

	var tiledTokenSum int64
	for _, r := range append(slices.Clone(win1), win2...) {
		if r["is_token_leaf"] == true {
			tiledTokenSum += intOrZero(r, "gen_ai_usage_input_tokens")
		}
	}
	if tiledTokenSum != 290 {
		t.Fatalf("tiled [t0, t1) U [t1, t2) token leaf sum = %d, want 290 (250 + 40)", tiledTokenSum)
	}

	t.Run("multi_hop_46h_ancestor_chain_enclosing_vs_truncated_context", func(t *testing.T) {
		// Repro 1 (P1-2): g@0h -> p(g)@23h -> c(p)@46h, each hop within 24h.
		// Output window is [46h, 47h).
		// - With an enclosing context horizon [0h, 48h), c matches v_gen_ai_agent_trajectory:
		//   depth = 2, root_span_id = "g", is_orphan = false, step_index = 3.
		// - With a truncated context horizon [22h, 48h) that omits g@0h, c is
		//   computed strictly within [22h, 48h): depth = 1, root_span_id = "p",
		//   is_orphan = true, step_index = 2.
		chainSpans := []map[string]any{
			makeSpanAt("t-46h", "g", "", "invoke_agent", "grandparent", t0, 100),
			makeSpanAt("t-46h", "p", "g", "invoke_agent", "parent", t0+23*hourMicros, 100),
			makeSpanAt("t-46h", "c", "p", "invoke_agent", "child", t0+46*hourMicros, 100),
		}
		viewRows := genAIAgentTrajectoryView(t, chainSpans)
		requireCols(t, "view c@46h", onlyRow(t, "c", viewRows, "span_id", "c"), map[string]any{
			"depth":        int64(2),
			"root_span_id": "g",
			"is_orphan":    false,
			"step_index":   int64(3),
			"agent_path":   []string{"grandparent", "parent", "child"},
		})

		enclosingTVF := genAIAgentTrajectoryTVF(t, chainSpans, t0+46*hourMicros, t0+47*hourMicros, t0, t0+48*hourMicros)
		requireCols(t, "enclosing context TVF c@46h", onlyRow(t, "c", enclosingTVF, "span_id", "c"), map[string]any{
			"depth":        int64(2),
			"root_span_id": "g",
			"is_orphan":    false,
			"step_index":   int64(3),
			"agent_path":   []string{"grandparent", "parent", "child"},
		})

		truncatedTVF := genAIAgentTrajectoryTVF(t, chainSpans, t0+46*hourMicros, t0+47*hourMicros, t0+22*hourMicros, t0+48*hourMicros)
		requireCols(t, "truncated context TVF c@46h", onlyRow(t, "c", truncatedTVF, "span_id", "c"), map[string]any{
			"depth":        int64(1),
			"root_span_id": "p",
			"is_orphan":    true,
			"step_index":   int64(2),
			"agent_path":   []string{"parent", "child"},
		})
	})

	t.Run("descendant_23h_later_token_leaf_enclosing_vs_truncated_context", func(t *testing.T) {
		// Repro 2 (P1-2): p@0h (100 input tokens) -> c(p)@23h (100 input tokens).
		// Output windows are [0h, 1h) and [23h, 24h).
		// - With an enclosing context horizon [0h, 24h), p sees descendant c@23h
		//   and sets is_token_leaf = false (matching v_gen_ai_agent_trajectory,
		//   token sum across [0h, 1h) and [23h, 24h) = 0 + 100 = 100).
		// - With a truncated context horizon [0h, 2h) that excludes c@23h, p has
		//   no descendant in-context and sets context-scoped is_token_leaf = true.
		tokSpans := []map[string]any{
			makeSpanAt("t-23h-tok", "p", "", "invoke_agent", "planner", t0, 100),
			makeSpanAt("t-23h-tok", "c", "p", "chat", "planner", t0+23*hourMicros, 100),
		}
		viewRows := genAIAgentTrajectoryView(t, tokSpans)
		requireCols(t, "view p@0h", onlyRow(t, "p", viewRows, "span_id", "p"), map[string]any{
			"is_leaf":       false,
			"is_token_leaf": false,
		})

		enclosingEarly := genAIAgentTrajectoryTVF(t, tokSpans, t0, t0+hourMicros, t0, t0+24*hourMicros)
		enclosingLate := genAIAgentTrajectoryTVF(t, tokSpans, t0+23*hourMicros, t0+24*hourMicros, t0, t0+24*hourMicros)
		requireCols(t, "enclosing context p@0h", onlyRow(t, "p", enclosingEarly, "span_id", "p"), map[string]any{
			"is_leaf":       false,
			"is_token_leaf": false,
		})
		requireCols(t, "enclosing context c@23h", onlyRow(t, "c", enclosingLate, "span_id", "c"), map[string]any{
			"is_leaf":       true,
			"is_token_leaf": true,
		})

		truncatedEarly := genAIAgentTrajectoryTVF(t, tokSpans, t0, t0+hourMicros, t0, t0+2*hourMicros)
		requireCols(t, "truncated context p@0h", onlyRow(t, "p", truncatedEarly, "span_id", "p"), map[string]any{
			"is_leaf":       true,
			"is_token_leaf": true,
		})
	})

	t.Run("same_trace_root_30h_apart_step_index_enclosing_vs_truncated_context", func(t *testing.T) {
		// Repro 3 (P1-2): independent same-trace roots r1@0h and r2@30h, queried
		// for output window [30h, 31h).
		// - With an enclosing context horizon [0h, 31h), r2 has step_index = 2
		//   (matching v_gen_ai_agent_trajectory).
		// - With a truncated context horizon [6h, 31h) that omits r1@0h, r2 has
		//   context-scoped step_index = 1.
		stepSpans := []map[string]any{
			makeSpanAt("t-30h-step", "r1", "", "invoke_agent", "planner", t0, 50),
			makeSpanAt("t-30h-step", "r2", "", "invoke_agent", "planner", t0+30*hourMicros, 50),
		}
		viewRows := genAIAgentTrajectoryView(t, stepSpans)
		requireCols(t, "view r2@30h", onlyRow(t, "r2", viewRows, "span_id", "r2"), map[string]any{
			"step_index": int64(2),
		})

		enclosing := genAIAgentTrajectoryTVF(t, stepSpans, t0+30*hourMicros, t0+31*hourMicros, t0, t0+31*hourMicros)
		requireCols(t, "enclosing context r2@30h", onlyRow(t, "r2", enclosing, "span_id", "r2"), map[string]any{
			"step_index": int64(2),
		})

		truncated := genAIAgentTrajectoryTVF(t, stepSpans, t0+30*hourMicros, t0+31*hourMicros, t0+6*hourMicros, t0+31*hourMicros)
		requireCols(t, "truncated context r2@30h", onlyRow(t, "r2", truncated, "span_id", "r2"), map[string]any{
			"step_index": int64(1),
		})
	})
}

func TestTrajectoryViewModelMatchesViewSQL(t *testing.T) {
	sql := fmt.Sprintf(schema.GenAIAgentTrajectoryViewQuery, confProject, confDataset)
	if strings.Contains(sql, "[OFFSET(ARRAY_LENGTH(t.agent_path)") {
		t.Fatalf("v_gen_ai_agent_trajectory must use SAFE_OFFSET on t.agent_path, got:\n%s", sql)
	}
	for _, forbidden := range []string{"WITH RECURSIVE", "hop0 AS", "visited_span_ids", "rooted_chains"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("v_gen_ai_agent_trajectory must not contain legacy recursive/binary-lifting construct %q", forbidden)
		}
	}
	requireSQL(t, "v_gen_ai_agent_trajectory", sql,
		"WITH spans AS (",
		// declaredAgentName, agentPathName, and cache token columns.
		`error_type, COALESCE( JSON_VALUE(attributes, '$."gen_ai.agent.name"'), JSON_VALUE(attributes, '$."gcp.vertex.agent.name"') ) AS declared_agent_name, `+
			`COALESCE( JSON_VALUE(attributes, '$."gen_ai.agent.name"'), JSON_VALUE(attributes, '$."gcp.vertex.agent.name"'), `+
			`IF(gen_ai_operation_name IN ('invoke_agent', 'create_agent'), gen_ai_agent_name, NULL) ) AS agent_path_name, `+
			`gen_ai_usage_cache_read_input_tokens, gen_ai_usage_cache_creation_input_tokens FROM`,
		"FROM `"+confProject+"."+confDataset+".v_gen_ai_spans` "+
			"QUALIFY ROW_NUMBER() OVER ( PARTITION BY trace_id, service_name, span_id ORDER BY start_time ASC, end_time DESC, span_name ASC, duration_nano DESC ) = 1",
		"topo_raw AS ( SELECT trace_id, service_name, ARRAY_AGG( STRUCT( start_time, span_id, parent_span_id, (parent_span_id IS NOT NULL AND parent_span_id != '') AS has_parent_id, (gen_ai_operation_name IN ('invoke_agent', 'create_agent')) AS is_agent_op, (declared_agent_name IS NOT NULL) AS has_declared_agent, COALESCE(declared_agent_name, gen_ai_agent_name) AS resolved_agent_name, agent_path_name, (gen_ai_usage_input_tokens IS NOT NULL) AS has_in, (gen_ai_usage_output_tokens IS NOT NULL) AS has_out, (gen_ai_usage_reasoning_tokens IS NOT NULL) AS has_reas, (gen_ai_usage_cache_read_input_tokens IS NOT NULL) AS has_cache_read, (gen_ai_usage_cache_creation_input_tokens IS NOT NULL) AS has_cache_creation ) ORDER BY start_time ASC, span_id ASC ) AS topo_nodes FROM spans GROUP BY trace_id, service_name )",
		"topo_edges AS ( SELECT g.trace_id, g.service_name, g.topo_nodes, ARRAY( SELECT AS STRUCT p_idx AS raw_parent_idx, IF( p_idx IS NOT NULL AND p.start_time BETWEEN TIMESTAMP_SUB(n.start_time, INTERVAL 24 HOUR) AND TIMESTAMP_ADD(n.start_time, INTERVAL 1 HOUR), p_idx, CAST(NULL AS INT64) ) AS tree_parent_idx FROM UNNEST(g.topo_nodes) AS n WITH OFFSET AS n_idx LEFT JOIN UNNEST(g.topo_nodes) AS p WITH OFFSET AS p_idx ON n.has_parent_id AND p.span_id = n.parent_span_id ORDER BY n_idx ASC ) AS edges FROM topo_raw AS g )",
		"topo_walks AS (",
		"SELECT COUNT(anc_idx) FROM UNNEST([ e0.tree_parent_idx,",
		"LEFT JOIN UNNEST([g.edges[SAFE_OFFSET(e15.tree_parent_idx)]]) AS e16 ON TRUE ORDER BY n_idx ASC ) AS tree_info FROM topo_edges AS g )",
		"topo_emitted AS ( SELECT g.trace_id, g.service_name, g.topo_nodes, g.edges, g.tree_info, ARRAY( SELECT IF( ti.depth <= 16 AND e.raw_parent_idx IS NOT NULL AND e.raw_parent_idx != n_idx AND g.tree_info[SAFE_OFFSET(e.raw_parent_idx)].depth <= 16, e.raw_parent_idx, CAST(NULL AS INT64) ) FROM UNNEST(g.edges) AS e WITH OFFSET AS n_idx INNER JOIN UNNEST([g.tree_info[OFFSET(n_idx)]]) AS ti ON TRUE ORDER BY n_idx ASC ) AS emitted_parent_idxs FROM topo_walks AS g )",
		"topo_ancestors AS (",
		"LEFT JOIN UNNEST([g.emitted_parent_idxs[SAFE_OFFSET(p31)]]) AS p32 ON TRUE ORDER BY n_idx ASC ) AS emitted_ancs FROM topo_emitted AS g )",
		"topo_cov AS ( SELECT g.trace_id, g.service_name, g.topo_nodes, g.edges, g.tree_info, ARRAY( SELECT AS STRUCT anc_idx, LOGICAL_OR(d_node.has_in) AS has_input, LOGICAL_OR(d_node.has_out) AS has_output, LOGICAL_OR(d_node.has_reas) AS has_reasoning, LOGICAL_OR(d_node.has_cache_read) AS has_cache_read, LOGICAL_OR(d_node.has_cache_creation) AS has_cache_creation FROM UNNEST(g.emitted_ancs) AS d_anc WITH OFFSET AS d_idx INNER JOIN UNNEST([g.topo_nodes[OFFSET(d_idx)]]) AS d_node ON TRUE INNER JOIN UNNEST(d_anc.anc_idxs) AS anc_idx INNER JOIN UNNEST([g.topo_nodes[OFFSET(anc_idx)]]) AS a_node ON TRUE WHERE (d_node.has_in OR d_node.has_out OR d_node.has_reas OR d_node.has_cache_read OR d_node.has_cache_creation) AND ( d_idx NOT IN UNNEST(g.emitted_ancs[OFFSET(anc_idx)].anc_idxs) OR d_node.start_time > a_node.start_time OR (d_node.start_time = a_node.start_time AND d_node.span_id > a_node.span_id) ) GROUP BY anc_idx ) AS cov_rows FROM topo_ancestors AS g )",
		"resolved_topology AS (",
		"WHERE ti.depth <= 16 )",
		"trajectory AS (",
		"FROM resolved_topology AS r INNER JOIN spans AS s ON s.trace_id = r.trace_id AND s.span_id = r.span_id AND s.service_name IS NOT DISTINCT FROM r.service_name )",
		"IF( COALESCE(token_leaf_check.has_input, FALSE) AND ( (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE)) OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE)) OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE)) OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE)) ), CAST(NULL AS INT64), t.gen_ai_usage_input_tokens ) AS gen_ai_usage_input_tokens,",
		"IF( COALESCE(token_leaf_check.has_output, FALSE) AND ( (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE)) OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE)) OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE)) OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE)) ), CAST(NULL AS INT64), t.gen_ai_usage_output_tokens ) AS gen_ai_usage_output_tokens,",
		"IF( COALESCE(token_leaf_check.has_reasoning, FALSE) AND ( (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE)) OR (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE)) OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE)) OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE)) ), CAST(NULL AS INT64), t.gen_ai_usage_reasoning_tokens ) AS gen_ai_usage_reasoning_tokens,",
		"ROW_NUMBER() OVER ( PARTITION BY t.trace_id, t.service_name ORDER BY t.start_time ASC, t.span_id ASC ) AS step_index,",
		"(leaf_check.span_id IS NULL) AS is_leaf,",
		"( (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE)) OR (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE)) OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE)) OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE)) OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE)) ) AS is_token_leaf,",
		"IF( COALESCE(token_leaf_check.has_cache_read, FALSE) AND ( (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE)) OR (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE)) OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE)) OR (t.gen_ai_usage_cache_creation_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_creation, FALSE)) ), CAST(NULL AS INT64), t.gen_ai_usage_cache_read_input_tokens ) AS gen_ai_usage_cache_read_input_tokens,",
		"IF( COALESCE(token_leaf_check.has_cache_creation, FALSE) AND ( (t.gen_ai_usage_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_input, FALSE)) OR (t.gen_ai_usage_output_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_output, FALSE)) OR (t.gen_ai_usage_reasoning_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_reasoning, FALSE)) OR (t.gen_ai_usage_cache_read_input_tokens IS NOT NULL AND NOT COALESCE(token_leaf_check.has_cache_read, FALSE)) ), CAST(NULL AS INT64), t.gen_ai_usage_cache_creation_input_tokens ) AS gen_ai_usage_cache_creation_input_tokens",
		"FROM trajectory AS t LEFT JOIN UNNEST([STRUCT(t.leaf_parent_span_id AS span_id)]) AS leaf_check ON leaf_check.span_id IS NOT NULL LEFT JOIN UNNEST([ STRUCT( t.cov_has_input AS has_input, t.cov_has_output AS has_output, t.cov_has_reasoning AS has_reasoning, t.cov_has_cache_read AS has_cache_read, t.cov_has_cache_creation AS has_cache_creation ) ]) AS token_leaf_check ON TRUE",
	)

	tvfSQL := fmt.Sprintf(schema.GenAIAgentTrajectoryTVFDDL, confProject, confDataset)
	for _, forbidden := range []string{"WITH RECURSIVE", "hop0 AS", "visited_span_ids", "rooted_chains"} {
		if strings.Contains(tvfSQL, forbidden) {
			t.Fatalf("tvf_gen_ai_agent_trajectory must not contain legacy recursive/binary-lifting construct %q", forbidden)
		}
	}
	requireSQL(t, "tvf_gen_ai_agent_trajectory", tvfSQL,
		"CREATE OR REPLACE TABLE FUNCTION `"+confProject+"."+confDataset+".tvf_gen_ai_agent_trajectory`(start_ts TIMESTAMP, end_ts TIMESTAMP, context_start_ts TIMESTAMP, context_end_ts TIMESTAMP) AS (",
		"WHERE start_time >= context_start_ts AND start_time < context_end_ts",
		"gen_ai_usage_cache_read_input_tokens, gen_ai_usage_cache_creation_input_tokens",
		"topo_raw AS (",
		"topo_edges AS (",
		"topo_walks AS (",
		"topo_emitted AS (",
		"topo_ancestors AS (",
		"topo_cov AS (",
		"resolved_topology AS (",
		"ROW_NUMBER() OVER ( PARTITION BY g.trace_id, g.service_name ORDER BY n.start_time ASC, n.span_id ASC ) AS step_index,",
		"WHERE ti.depth <= 16 )",
		"trajectory AS (",
		"t.depth, t.root_span_id, t.nearest_agent_span_id, t.nearest_agent_name, t.agent_path, t.is_orphan, t.step_index,",
		"AS gen_ai_usage_cache_read_input_tokens,",
		"AS gen_ai_usage_cache_creation_input_tokens",
		"WHERE t.start_time >= start_ts AND t.start_time < end_ts",
	)
}

func TestTrajectoryViewCacheTokenCoverageAndPartialOverlap(t *testing.T) {
	t0 := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC).UnixMicro()
	makeCacheSpan := func(traceID, spanID, parentID string, startMicros int64, extra map[string]any) map[string]any {
		row := map[string]any{
			"start_time":            startMicros,
			"end_time":              startMicros + 1000,
			"duration_nano":         int64(1_000_000),
			"duration_ms":           float64(1.0),
			"trace_id":              traceID,
			"span_id":               spanID,
			"span_name":             "op " + spanID,
			"span_kind":             int64(1),
			"status_code":           int64(1),
			"service_name":          "cache-svc",
			"gen_ai_operation_name": "invoke_agent",
			"gen_ai_agent_name":     "planner",
			"attributes":            `{"gen_ai.agent.name":"planner"}`,
		}
		if parentID != "" {
			row["parent_span_id"] = parentID
		}
		for k, v := range extra {
			row[k] = v
		}
		return row
	}

	spans := []map[string]any{
		// Trace 1 (partial overlap): parent reports input+output+reasoning+cache_read;
		// child reports input+output+cache_read. Parent remains is_token_leaf=true for
		// uncovered reasoning while nulling covered input/output/cache_read so cache_read
		// is never double-counted.
		makeCacheSpan("t-partial", "p1", "", t0, map[string]any{
			"gen_ai_usage_input_tokens":            int64(100),
			"gen_ai_usage_output_tokens":           int64(50),
			"gen_ai_usage_reasoning_tokens":        int64(30),
			"gen_ai_usage_cache_read_input_tokens": int64(80),
		}),
		makeCacheSpan("t-partial", "c1", "p1", t0+100, map[string]any{
			"gen_ai_usage_input_tokens":            int64(100),
			"gen_ai_usage_output_tokens":           int64(50),
			"gen_ai_usage_cache_read_input_tokens": int64(80),
		}),
		// Trace 2 (parent-only cache): parent reports input+cache_read+cache_creation;
		// child reports input only. Parent stays is_token_leaf=true, nulls input, keeps cache_*.
		makeCacheSpan("t-parent-cache", "p2", "", t0, map[string]any{
			"gen_ai_usage_input_tokens":                int64(200),
			"gen_ai_usage_cache_read_input_tokens":     int64(120),
			"gen_ai_usage_cache_creation_input_tokens": int64(40),
		}),
		makeCacheSpan("t-parent-cache", "c2", "p2", t0+100, map[string]any{
			"gen_ai_usage_input_tokens": int64(200),
		}),
		// Trace 3 (standalone cache-only span): only cache_creation reported -> is_token_leaf=true.
		makeCacheSpan("t-cache-only", "s3", "", t0, map[string]any{
			"gen_ai_usage_cache_creation_input_tokens": int64(75),
		}),
	}

	viewRows := genAIAgentTrajectoryView(t, spans)
	tvfRows := genAIAgentTrajectoryTVF(t, spans, 0, int64(1)<<60, 0, int64(1)<<60)
	if !reflect.DeepEqual(tvfRows, viewRows) {
		t.Fatalf("tvf_gen_ai_agent_trajectory rows differed from v_gen_ai_agent_trajectory:\ngot:  %#v\nwant: %#v", tvfRows, viewRows)
	}

	requireCols(t, "p1 partial leaf", onlyRow(t, "p1", viewRows, "span_id", "p1"), map[string]any{
		"is_token_leaf":                            true,
		"gen_ai_usage_input_tokens":                nil,
		"gen_ai_usage_output_tokens":               nil,
		"gen_ai_usage_reasoning_tokens":            int64(30),
		"gen_ai_usage_cache_read_input_tokens":     nil,
		"gen_ai_usage_cache_creation_input_tokens": nil,
	})
	requireCols(t, "c1 leaf", onlyRow(t, "c1", viewRows, "span_id", "c1"), map[string]any{
		"is_token_leaf":                        true,
		"gen_ai_usage_input_tokens":            int64(100),
		"gen_ai_usage_output_tokens":           int64(50),
		"gen_ai_usage_cache_read_input_tokens": int64(80),
	})
	requireCols(t, "p2 parent-only cache leaf", onlyRow(t, "p2", viewRows, "span_id", "p2"), map[string]any{
		"is_token_leaf":                            true,
		"gen_ai_usage_input_tokens":                nil,
		"gen_ai_usage_cache_read_input_tokens":     int64(120),
		"gen_ai_usage_cache_creation_input_tokens": int64(40),
	})
	requireCols(t, "s3 cache-only leaf", onlyRow(t, "s3", viewRows, "span_id", "s3"), map[string]any{
		"is_token_leaf":                            true,
		"gen_ai_usage_cache_creation_input_tokens": int64(75),
	})

	var sumCacheRead, sumCacheCreate int64
	for _, r := range viewRows {
		if r["is_token_leaf"] == true {
			sumCacheRead += intOrZero(r, "gen_ai_usage_cache_read_input_tokens")
			sumCacheCreate += intOrZero(r, "gen_ai_usage_cache_creation_input_tokens")
		}
	}
	if sumCacheRead != 200 {
		t.Errorf("leaf sum gen_ai_usage_cache_read_input_tokens = %d, want 200 (80 + 120)", sumCacheRead)
	}
	if sumCacheCreate != 115 {
		t.Errorf("leaf sum gen_ai_usage_cache_creation_input_tokens = %d, want 115 (40 + 75)", sumCacheCreate)
	}
}
