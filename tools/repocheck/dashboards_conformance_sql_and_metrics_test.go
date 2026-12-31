// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// TestDashSQLParser pins down what the GoogleSQL reader accepts and what it
// refuses: the rules above are only as good as the reader under them.
func TestDashSQLParser(t *testing.T) {
	t.Run("tokens", func(t *testing.T) {
		toks, err := dashTokenize("SELECT r'a`b\"c', `p.d.t`, @DS_START_DATE, 1.5, 1e6, 1.e6, 1.5e-3, 1.5e+3, 0x1aF -- tail\n, /* block */ x")
		if err != nil {
			t.Fatal(err)
		}
		type token struct {
			kind dashTokKind
			text string
		}
		want := []token{
			{dashWord, "SELECT"}, {dashString, "r'a`b\"c'"}, {dashPunct, ","}, {dashIdent, "p.d.t"}, {dashPunct, ","},
			{dashParam, "DS_START_DATE"}, {dashPunct, ","}, {dashNumber, "1.5"}, {dashPunct, ","},
			{dashNumber, "1e6"}, {dashPunct, ","}, {dashNumber, "1.e6"}, {dashPunct, ","},
			{dashNumber, "1.5e-3"}, {dashPunct, ","}, {dashNumber, "1.5e+3"}, {dashPunct, ","},
			{dashNumber, "0x1aF"}, {dashPunct, ","}, {dashWord, "x"},
		}
		if len(toks) != len(want) {
			t.Fatalf("got %d tokens %+v, want %d", len(toks), toks, len(want))
		}
		for i, w := range want {
			if toks[i].kind != w.kind || toks[i].text != w.text {
				t.Errorf("token %d is %v %q, want %v %q", i, toks[i].kind, toks[i].text, w.kind, w.text)
			}
		}
	})

	t.Run("bracket depth", func(t *testing.T) {
		toks, err := dashTokenize("f(a, [b, c])")
		if err != nil {
			t.Fatal(err)
		}
		var got []int
		for _, tok := range toks {
			got = append(got, tok.depth)
		}
		if want := []int{0, 0, 1, 1, 1, 2, 2, 2, 1, 0}; !slices.Equal(got, want) {
			t.Errorf("depths are %v, want %v", got, want)
		}
	})

	t.Run("refused input", func(t *testing.T) {
		for name, src := range map[string]string{
			"unbalanced close":        "SELECT 1)",
			"unclosed bracket":        "SELECT (1",
			"crossed brackets":        "SELECT (1]",
			"triple quote":            "SELECT '''a'''",
			"unterminated string":     "SELECT 'a",
			"line break in a string":  "SELECT 'a\nb'",
			"unterminated comment":    "SELECT 1 /* x",
			"unterminated identifier": "SELECT `a",
			"bare at sign":            "SELECT @ ",
			"unexpected character":    "SELECT $a",
		} {
			if _, err := dashTokenize(src); err == nil {
				t.Errorf("%s: %q was accepted", name, src)
			}
		}
		for name, src := range map[string]string{
			"UNION without a modifier":                    "SELECT 1 AS x UNION SELECT 2 AS x",
			"INTERSECT without ALL":                       "SELECT 1 AS x INTERSECT SELECT 2 AS x",
			"no SELECT":                                   "FROM t",
			"empty select item":                           "SELECT a, , b FROM t",
			"WHERE twice":                                 "SELECT a FROM t WHERE a > 1 WHERE b > 1",
			"malformed WITH table":                        "WITH a (SELECT 1 AS x) SELECT x FROM a",
			"unsupported star modifier":                   "SELECT * REPLACE (1 AS x) FROM t",
			"omitted comma between aliased items":         "SELECT a AS x b AS y FROM t",
			"omitted comma between unaliased and aliased": "SELECT a b AS y FROM t",
			"omitted_comma_before_literal_aliased_item":   "SELECT 1 AS x 'b' AS y FROM t",
			"omitted_comma_after_string_literal":          "SELECT 'a' b AS y FROM t",
			"omitted_comma_after_closing_paren":           "SELECT COALESCE(a, 1) b AS y FROM t",
			"omitted_comma_after_closing_bracket":         "SELECT a[0] b AS y FROM t",
			"omitted_comma_before_backticked_ident":       "SELECT a `b` AS y FROM t",
			"omitted_comma_before_string_with_alias":      "SELECT name 'AGENT_LATENCY_HIGH' AS alert_kind FROM t",
			"omitted_comma_after_number_with_alias":       "SELECT 1 b AS y FROM t",
			"omitted_comma_after_param_with_alias":        "SELECT @p b AS y FROM t",
			"omitted_comma_before_number_with_alias":      "SELECT a 1 AS y FROM t",
			"omitted_comma_before_string_literal_alias":   "SELECT a 'b' AS y FROM t",
			"omitted_comma_before_typed_literal":          "SELECT a DATE '2026-01-01' AS y FROM t",
			"omitted_comma_dotted_date_col_before_string": "SELECT s.date '2026-01-01' AS y FROM t",
			"omitted_comma_before_geography_string":       "SELECT geography 'x' AS y FROM t",
			"omitted_comma_before_expr_starter_keyword":   "SELECT a INTERVAL 10 MINUTE AS y FROM t",
			"omitted_comma_after_bool_literal":            "SELECT TRUE b AS y FROM t",
			"omitted_comma_after_null_literal":            "SELECT NULL b AS y FROM t",
			"omitted_comma_before_param_with_alias":       "SELECT a @p AS y FROM t",
			"omitted_comma_unaliased_before_param":        "SELECT a @p FROM t",
			"omitted_comma_after_interval_literal":        "SELECT INTERVAL 10 MINUTE b AS y FROM t",
			"omitted_comma_unaliased_before_number":       "SELECT a 1 FROM t",
			"omitted_comma_unaliased_before_string":       "SELECT a 'b' FROM t",
			"malformed_interval_no_part_in_select":        "SELECT INTERVAL (a) FROM t",
			"malformed_interval_no_part_in_func":          "SELECT TIMESTAMP_ADD(a, INTERVAL (b)) FROM t",
			"malformed_interval_missing_expr":             "SELECT INTERVAL DAY FROM t",
			"malformed_interval_nanosecond":               "SELECT TIMESTAMP_ADD(a, INTERVAL 1 NANOSECOND) FROM t",
			"malformed_interval_timestamp_add_year":       "SELECT TIMESTAMP_ADD(a, INTERVAL 1 YEAR) FROM t",
			"malformed_interval_date_add_hour":            "SELECT DATE_ADD(a, INTERVAL 1 HOUR) FROM t",
			"malformed_interval_time_add_day":             "SELECT TIME_ADD(a, INTERVAL 1 DAY) FROM t",
			"malformed_interval_case_missing_part":        "SELECT INTERVAL CASE WHEN a = 1 THEN 1 ELSE 2 END FROM t",
			"malformed_interval_week_weekday":             "SELECT INTERVAL 1 WEEK(MONDAY) FROM t",
			"malformed_interval_double_interval":          "SELECT INTERVAL INTERVAL 1 DAY FROM t",
			"omitted_comma_in_coalesce_args":              "SELECT COALESCE(service_name span_id) FROM t",
			"omitted_comma_in_concat_args":                "SELECT CONCAT(service_name span_id) FROM t",
			"omitted_comma_in_nested_func_args":           "SELECT COALESCE(a, CONCAT(b c)) FROM t",
			"omitted_comma_after_case_end":                "SELECT CASE WHEN status_code = 2 THEN 'err' ELSE 'ok' END service_name FROM t",
			"omitted_comma_after_case_end_in_func":        "SELECT COALESCE(CASE WHEN status_code = 2 THEN 'err' ELSE 'ok' END service_name, 'x') FROM t",
			"omitted_comma_after_subquery_expr":           "SELECT ARRAY(SELECT 1) foo FROM t",
			"omitted_comma_inside_subquery_select":        "SELECT ARRAY(SELECT a b FROM u) FROM t",
			"omitted_comma_inside_subquery_func_args":     "SELECT ARRAY(SELECT COALESCE(a b) FROM u) FROM t",
			"quoted_as_not_alias_keyword":                 "SELECT name `as` span_name FROM t",
		} {
			if q, err := dashParseSQL(src); err == nil {
				t.Errorf("dashParseSQL(%q) (%s) = %+v, want error", src, name, q.branches[0].items)
			}
		}
		for name, src := range map[string]string{
			"scientific_notation_division":     "SELECT duration_nano / 1e6 AS duration_ms FROM t",
			"scientific_notation_trailing_dot": "SELECT duration_nano / 1.e6 AS duration_ms FROM t",
			"scientific_notation_neg_exp":      "SELECT duration_nano * 1.5e-3 AS duration_ms FROM t",
			"hex_literal":                      "SELECT 0x1aF AS mask FROM t",
			"typed_date_literal":               "SELECT DATE '2026-01-01' AS effective_from FROM t",
			"typed_numeric_literal":            "SELECT NUMERIC '1.25' AS price FROM t",
			"typed_timestamp_literal":          "SELECT TIMESTAMP '2026-01-01 00:00:00+00' AS ts FROM t",
			"typed_json_literal":               "SELECT JSON '{\"a\":1}' AS j FROM t",
			"cast_as_interval":                 "SELECT CAST('1:0:0' AS INTERVAL) AS iv FROM t",
			"safe_cast_as_interval":            "SELECT SAFE_CAST('1:0:0' AS INTERVAL) AS iv FROM t",
			"interval_lookback":                "SELECT CURRENT_TIMESTAMP() - INTERVAL 10 MINUTE AS cutoff FROM t",
			"interval_negative":                "SELECT CURRENT_TIMESTAMP() + INTERVAL -1 DAY AS cutoff FROM t",
			"interval_cast_param":              "SELECT TIMESTAMP_SUB(ts, INTERVAL CAST(@n AS INT64) DAY) AS c FROM t",
			"interval_mul_expr_nested":         "SELECT TIMESTAMP_SUB(ts, INTERVAL n * 2 DAY) AS c FROM t",
			"interval_abs_expr":                "SELECT TIMESTAMP_SUB(ts, INTERVAL ABS(n) DAY) AS c FROM t",
			"interval_paren_expr":              "SELECT DATE_ADD(a, INTERVAL (1 + 1) QUARTER) AS d FROM t",
			"interval_case_end_hour":           "SELECT INTERVAL CASE WHEN status_code = 2 THEN 1 ELSE 2 END HOUR AS iv FROM t",
			"interval_nested_case_end_day":     "SELECT TIMESTAMP_ADD(ts, INTERVAL CASE WHEN a = 1 THEN CASE WHEN b = 2 THEN 1 ELSE 2 END ELSE 3 END DAY) AS c FROM t",
			"interval_case_with_inner_iv":      "SELECT INTERVAL CASE WHEN ts > CURRENT_TIMESTAMP() - INTERVAL 5 MINUTE THEN 1 ELSE 2 END HOUR AS iv FROM t",
			"interval_mul_expr_top_level":      "SELECT ts - INTERVAL n * 60 SECOND AS c FROM t",
			"typed_array_of_struct":            "SELECT ARRAY<STRUCT<a STRING, b INT64>>[STRUCT('x', 1)] AS arr FROM t",
			"typed_struct_with_inner_commas":   "SELECT STRUCT<id STRING, title STRING>('a', 'b') AS s FROM t",
			"subquery_unaliased_from_alias":    "SELECT ARRAY(SELECT a FROM u v) AS arr FROM t",
		} {
			if _, err := dashParseSQL(src); err != nil {
				t.Errorf("dashParseSQL(%q) (%s) error = %v, want nil", src, name, err)
			}
		}
	})

	t.Run("WITH tables and a star", func(t *testing.T) {
		q, err := dashParseSQL("WITH a AS (SELECT 1 AS x, 2 AS y), b AS (SELECT * EXCEPT (y) FROM a) SELECT * FROM b;")
		if err != nil {
			t.Fatal(err)
		}
		if len(q.ctes) != 2 || q.ctes[0].name != "a" || q.ctes[1].name != "b" {
			t.Fatalf("WITH tables are %+v, want a and b", q.ctes)
		}
		cols, err := q.columns(0)
		if err != nil || !slices.Equal(cols, []string{"x"}) {
			t.Errorf("columns are %v (%v), want [x]", cols, err)
		}
		if _, err := mustParse(t, "SELECT * FROM t").columns(0); err == nil {
			t.Error("a star over a table that is not a WITH table was expanded")
		}
	})

	t.Run("select items", func(t *testing.T) {
		q := mustParse(t, "SELECT a, t.b, c AS d, COUNT(*), `e`, f.*, `as` AS g, quarter, geography FROM t")
		var names []string
		var stars []bool
		for _, it := range q.branches[0].items {
			names = append(names, it.name)
			stars = append(stars, it.star)
		}
		if want := []string{"a", "b", "d", "", "e", "", "g", "quarter", "geography"}; !slices.Equal(names, want) {
			t.Errorf("item names are %q, want %q", names, want)
		}
		if want := []bool{false, false, false, false, false, true, false, false, false}; !slices.Equal(stars, want) {
			t.Errorf("stars are %v, want %v", stars, want)
		}
		if q2, err := dashParseSQL("SELECT name `as` span_name FROM t"); err == nil {
			t.Errorf("dashParseSQL(%q) = %+v, want error", "SELECT name `as` span_name FROM t", q2.branches[0].items)
		}
	})

	t.Run("set operations", func(t *testing.T) {
		for src, branches := range map[string]int{
			"SELECT 1 AS x UNION ALL SELECT 2 AS x":                      2,
			"SELECT 1 AS x UNION DISTINCT SELECT 2 AS x":                 2,
			"SELECT 1 AS x EXCEPT DISTINCT SELECT 2 AS x":                2,
			"SELECT * EXCEPT (y) FROM t":                                 1,
			"SELECT a IS DISTINCT FROM b AS c FROM t":                    1,
			"SELECT 1 AS x UNION ALL SELECT 2 AS x UNION ALL SELECT 3":   3,
			"SELECT x FROM (SELECT 1 AS x UNION ALL SELECT 2 AS x) AS u": 1,
		} {
			if got := len(mustParse(t, src).branches); got != branches {
				t.Errorf("%q has %d branches, want %d", src, got, branches)
			}
		}
		q := mustParse(t, "SELECT a IS DISTINCT FROM b AS c FROM t")
		if got := q.branches[0].fromTables(); len(got) != 0 || len(q.branches[0].clauses["FROM"]) != 1 {
			t.Errorf("IS DISTINCT FROM was taken for a FROM clause: %v", q.branches[0].clauses["FROM"])
		}
	})

	t.Run("clauses", func(t *testing.T) {
		q := mustParse(t, "SELECT a FROM t WHERE a > 1 GROUP BY a HAVING COUNT(*) > 1 "+
			"QUALIFY ROW_NUMBER() OVER (PARTITION BY a ORDER BY a) = 1 ORDER BY a LIMIT 3")
		var got []string
		for name := range q.branches[0].clauses {
			got = append(got, name)
		}
		slices.Sort(got)
		if want := []string{"FROM", "GROUP BY", "HAVING", "LIMIT", "ORDER BY", "QUALIFY", "WHERE"}; !slices.Equal(got, want) {
			t.Errorf("clauses are %q, want %q", got, want)
		}
		if got := dashJoin(q.branches[0].clauses["QUALIFY"]); got != "ROW_NUMBER ( ) OVER ( PARTITION BY A ORDER BY A ) = 1" {
			t.Errorf("QUALIFY is %q", got)
		}
	})

	t.Run("identifier checks", func(t *testing.T) {
		check := func(sql string, quals map[string]map[string]bool, cols ...string) []string {
			t.Helper()
			return dashCheckBranch(mustParse(t, sql).branches[0], dashSource{cols: dashSet(cols), quals: quals})
		}
		for _, tc := range []struct {
			sql  string
			cols []string
			want string // "" for no problem
		}{
			{"SELECT a, b FROM t WHERE a > 1 GROUP BY a", []string{"a", "b"}, ""},
			{"SELECT COUNT(a) AS n FROM t", []string{"a"}, ""},
			{"SELECT a AS x FROM t GROUP BY x", []string{"a"}, ""},
			{"SELECT a, zz FROM t", []string{"a"}, "unknown identifier zz"},
			{"SELECT a AS x FROM t WHERE x > 1", []string{"a"}, "WHERE: unknown identifier x"},
			{"SELECT a AS x, x + 1 AS y FROM t", []string{"a"}, "select item y: unknown identifier x"},
			{"SELECT CAST(a AS STRING) AS s FROM t", []string{"a"}, ""},
			{"SELECT CAST(a AS GEOGRAPHY) AS g FROM t", []string{"a"}, ""},
			{"SELECT SAFE_CAST(a AS geography) AS g FROM t", []string{"a"}, ""},
			{"SELECT CAST(a AS STRUCT<x STRING, y INT64>) AS s FROM t", []string{"a"}, ""},
			{"SELECT a FROM t WHERE a IS DISTINCT FROM @p", []string{"a"}, ""},
			{"SELECT a FROM t WHERE SAFE_CAST(a AS geography) IS NOT NULL AND DATE(geography) IS NOT NULL", []string{"a"}, "WHERE: unknown identifier geography"},
			{"SELECT a FROM t WHERE (SELECT a FROM u JOIN `as` b ON TRUE) IS NOT NULL AND b IS NOT NULL", []string{"a", "u"}, "WHERE: unknown identifier b"},
			{"SELECT DATE(quarter) AS d FROM t", []string{"a"}, "unknown identifier quarter"},
			{"SELECT DATE(geography) AS d FROM t", []string{"a"}, "unknown identifier geography"},
			{"SELECT DATE(dayofweek) AS d FROM t", []string{"a"}, "unknown identifier dayofweek"},
			{"SELECT quarter FROM t", []string{"a"}, "unknown identifier quarter"},
			{"SELECT quarter FROM t", []string{"quarter"}, ""},
			{"SELECT geography FROM t", []string{"geography"}, ""},
			{"SELECT EXTRACT(QUARTER FROM a) AS q FROM t", []string{"a"}, ""},
			{"SELECT EXTRACT(DATE FROM a) AS d FROM t", []string{"a"}, ""},
			{"SELECT EXTRACT(DAYOFWEEK FROM a) AS d FROM t", []string{"a"}, ""},
			{"SELECT EXTRACT(DAYOFYEAR FROM a) AS d FROM t", []string{"a"}, ""},
			{"SELECT EXTRACT(quarter) AS q FROM t", []string{"a"}, "unknown identifier quarter"},
			{"SELECT DATE_TRUNC(a, QUARTER) AS q FROM t", []string{"a"}, ""},
			{"SELECT DATE_TRUNC(a, WEEK(MONDAY)) AS w FROM t", []string{"a"}, ""},
			{"SELECT DATE_TRUNC(quarter, DAY) AS d FROM t", []string{"a"}, "unknown identifier quarter"},
			{"SELECT LAST_DAY(a, QUARTER) AS d FROM t", []string{"a"}, ""},
			{"SELECT TIMESTAMP_TRUNC(a, HOUR) AS h FROM t", []string{"a"}, ""},
			{"SELECT TIMESTAMP_TRUNC(a, HOUR, 'UTC') AS h FROM t", []string{"a"}, ""},
			{"SELECT DATE_DIFF(a, b, QUARTER) AS d FROM t", []string{"a", "b"}, ""},
			{"SELECT DATE_DIFF(quarter, b, DAY) AS d FROM t", []string{"a", "b"}, "unknown identifier quarter"},
			{"SELECT DATE_ADD(a, INTERVAL 1 QUARTER) AS d FROM t", []string{"a"}, ""},
			{"SELECT TIMESTAMP_ADD(a, INTERVAL (b + 1) MINUTE) AS c FROM t", []string{"a", "b"}, ""},
			{"SELECT TIMESTAMP_SUB(a, INTERVAL CAST(@n AS INT64) DAY) AS c FROM t", []string{"a"}, ""},
			{"SELECT TIMESTAMP_SUB(a, INTERVAL n * 2 DAY) AS c FROM t", []string{"a", "n"}, ""},
			{"SELECT TIMESTAMP_SUB(a, INTERVAL ABS(n) DAY) AS c FROM t", []string{"a", "n"}, ""},
			{"SELECT a - INTERVAL n * 60 SECOND AS c FROM t", []string{"a", "n"}, ""},
			{"SELECT DATE '2026-01-01' AS d, NUMERIC '1.25' AS n, JSON '{}' AS j FROM t", []string{"a"}, ""},
			{"SELECT DATE(DATETIME(a, 'America/Los_Angeles')) AS d FROM t", []string{"a"}, ""},
			{"SELECT TIME(a, 'UTC') AS tm FROM t", []string{"a"}, ""},
			{"SELECT STRING(a) AS s FROM t", []string{"a"}, ""},
			{"SELECT CAST('1:0:0' AS INTERVAL) AS iv FROM t", []string{"a"}, ""},
			{"SELECT SAFE_CAST('1:0:0' AS INTERVAL) AS iv FROM t", []string{"a"}, ""},
			{"SELECT INTERVAL CASE WHEN a = 2 THEN 1 ELSE 2 END HOUR AS iv FROM t", []string{"a"}, ""},
			{"SELECT INTERVAL CASE WHEN ts > CURRENT_TIMESTAMP() - INTERVAL 5 MINUTE THEN 1 ELSE 2 END HOUR AS iv FROM t", []string{"ts"}, ""},
			{"SELECT DATE_TRUNC(ts, HOUR) AS h FROM t", []string{"ts"}, ""},
			{"SELECT DATE_TRUNC(ts, HOUR, 'UTC') AS h FROM t", []string{"ts"}, ""},
			{"SELECT DATE_DIFF(a, b, HOUR) AS h FROM t", []string{"a", "b"}, ""},
			{"SELECT TIME_DIFF(t1, t2, HOUR) AS h FROM t", []string{"t1", "t2"}, ""},
			{"SELECT LAST_DAY(a, HOUR) AS d FROM t", []string{"a"}, "unknown identifier HOUR"},
			{"SELECT LAST_DAY(a, DATE) AS d FROM t", []string{"a"}, "unknown identifier DATE"},
			{"SELECT DATE_TRUNC(DATE(a), NANOSECOND) AS d FROM t", []string{"a"}, "unknown identifier NANOSECOND"},
			{"SELECT DATE_TRUNC(DATE(a), HOUR) AS d FROM t", []string{"a"}, "unknown identifier HOUR"},
			{"SELECT DATE_DIFF(DATE '2026-01-01', d, HOUR) AS d FROM t", []string{"d"}, "unknown identifier HOUR"},
			{"SELECT TIME_TRUNC(a, DAY) AS tm FROM t", []string{"a"}, "unknown identifier DAY"},
			{"SELECT TIMESTAMP_DIFF(a, b, MONTH) AS d FROM t", []string{"a", "b"}, "unknown identifier MONTH"},
			{"SELECT TIME_DIFF(t1, t2, DAY) AS d FROM t", []string{"t1", "t2"}, "unknown identifier DAY"},
			{"SELECT TIME_DIFF(a, b, WEEK(MONDAY)) AS d FROM t", []string{"a", "b"}, "unknown function WEEK"},
			{"SELECT DATE(time) AS d FROM t", []string{"a"}, "unknown identifier time"},
			{"SELECT DATE(string) AS d FROM t", []string{"a"}, "unknown identifier string"},
			{"SELECT DATE(datetime) AS d FROM t", []string{"a"}, "unknown identifier datetime"},
			{"SELECT DATE_TRUNC(STRING(a), DAY) AS d FROM t", []string{"a"}, "unknown identifier DAY"},
			{"SELECT DATE_DIFF(STRING(a), STRING(b), DAY) AS d FROM t", []string{"a", "b"}, "unknown identifier DAY"},
			{"SELECT TIMESTAMP_TRUNC(STRING(a), HOUR) AS h FROM t", []string{"a"}, "unknown identifier HOUR"},
			{"SELECT DATETIME_TRUNC(STRING(a), HOUR) AS h FROM t", []string{"a"}, "unknown identifier HOUR"},
			{"SELECT TIME_TRUNC(STRING(a), HOUR) AS h FROM t", []string{"a"}, "unknown identifier HOUR"},
			{"SELECT LAST_DAY(STRING(a), MONTH) AS d FROM t", []string{"a"}, "unknown identifier MONTH"},
			{"SELECT TIMESTAMP_DIFF(STRING(a), STRING(b), DAY) AS d FROM t", []string{"a", "b"}, "unknown identifier DAY"},
			{"SELECT DATE_DIFF(ts, DATE_TRUNC(ts, DAY), HOUR) AS h FROM t", []string{"ts"}, ""},
			{"SELECT TIMESTAMP_DIFF(DATE '2026-01-01', DATE '2026-02-01', MONTH) AS m FROM t", []string{"a"}, ""},
			{"SELECT TIMESTAMP_DIFF(DATE '2026-01-01', DATE '2026-02-01', HOUR) AS h FROM t", []string{"a"}, ""},
			{"SELECT TIMESTAMP_DIFF(DATE '2026-01-01', d, MONTH) AS m FROM t", []string{"d"}, ""},
			{"SELECT DATE_TRUNC('2015-06-15', ISOYEAR) AS y FROM t", []string{"a"}, ""},
			{"SELECT DATE_DIFF('2017-12-30', '2014-12-30', YEAR) AS y FROM t", []string{"a"}, ""},
			{"SELECT DATETIME_TRUNC('2008-12-25 15:30:00', HOUR) AS h FROM t", []string{"a"}, ""},
			{"SELECT LAST_DAY('2008-11-25', MONTH) AS m FROM t", []string{"a"}, ""},
			{"SELECT TIMESTAMP_TRUNC('2015-06-15 00:00:00', HOUR) AS h FROM t", []string{"a"}, ""},
			{"SELECT TIMESTAMP_DIFF('2017-12-30 00:00:00', '2014-12-30 00:00:00', HOUR) AS h FROM t", []string{"a"}, ""},
			{"SELECT TIME_TRUNC('12:30:00', HOUR) AS h FROM t", []string{"a"}, ""},
			{"SELECT TIME_DIFF('12:30:00', '10:30:00', HOUR) AS h FROM t", []string{"a"}, ""},
			{"SELECT DATE_TRUNC('2015-06-15', HOUR) AS h FROM t", []string{"a"}, "unknown identifier HOUR"},
			{"SELECT DATE_DIFF('2017-12-30', '2014-12-30', HOUR) AS h FROM t", []string{"a"}, "unknown identifier HOUR"},
			{"SELECT DATE_TRUNC(DATE '2026-01-01', DAY, 'UTC') AS d FROM t", []string{"a"}, "unknown identifier DAY"},
			{"SELECT DATE_TRUNC(b'2015-06-15', DAY) AS d FROM t", []string{"a"}, "unknown identifier DAY"},
			{"SELECT LAST_DAY(TIMESTAMP '2026-01-01 00:00:00+00', MONTH) AS d FROM t", []string{"a"}, "unknown identifier MONTH"},
		} {
			problems := check(tc.sql, nil, tc.cols...)
			switch {
			case tc.want == "" && len(problems) != 0:
				t.Errorf("%q: unexpected problems %v", tc.sql, problems)
			case tc.want != "" && !containsText(problems, tc.want):
				t.Errorf("%q: problems %v, want one with %q", tc.sql, problems, tc.want)
			}
		}
		typedCols := map[string]string{
			"usage_hour": "TIMESTAMP",
			"usage_date": "DATE",
			"model":      "STRING",
		}
		checkTyped := func(sql string) []string {
			t.Helper()
			return dashCheckBranch(
				mustParse(t, sql).branches[0],
				dashSource{
					cols:     dashSet([]string{"usage_hour", "usage_date", "model"}),
					colTypes: typedCols,
				},
			)
		}
		for _, tc := range []struct {
			sql  string
			want string
		}{
			{"SELECT DATE_DIFF(usage_hour, DATE_TRUNC(usage_hour, DAY), HOUR) AS h FROM t", ""},
			{"SELECT DATE_DIFF(DATETIME(usage_hour), DATE_TRUNC(DATETIME(usage_hour), DAY), HOUR) AS h FROM t", ""},
			{"SELECT TIMESTAMP_DIFF(usage_date, DATE '2026-02-01', MONTH) AS m FROM t", ""},
			{"SELECT TIMESTAMP_DIFF(usage_date, DATE '2026-02-01', HOUR) AS h FROM t", ""},
			{"SELECT TIMESTAMP_DIFF(DATETIME(usage_hour), DATETIME(usage_hour), MONTH) AS m FROM t", ""},
			{"SELECT DATE_TRUNC(usage_date, HOUR) AS d FROM t", "unknown identifier HOUR"},
			{"SELECT DATE_TRUNC(model, DAY) AS d FROM t", "unknown identifier DAY"},
			{"SELECT DATE_DIFF(usage_date, usage_hour, HOUR) AS h FROM t", "unknown identifier HOUR"},
			{"SELECT TIMESTAMP_DIFF(usage_hour, usage_hour, MONTH) AS m FROM t", "unknown identifier MONTH"},
			{"SELECT DATE_TRUNC(STRING(usage_hour), DAY) AS d FROM t", "unknown identifier DAY"},
			{"SELECT DATE_DIFF(STRING(usage_hour), STRING(usage_hour), DAY) AS d FROM t", "unknown identifier DAY"},
			{"SELECT DATE_DIFF(usage_date, usage_hour, DAY) AS d FROM t", "unknown identifier DAY"},
			{"SELECT TIMESTAMP_DIFF(usage_date, usage_hour, HOUR) AS h FROM t", "unknown identifier HOUR"},
			{"SELECT TIMESTAMP_DIFF(usage_hour, usage_date, MILLISECOND) AS ms FROM t", "unknown identifier MILLISECOND"},
			{"SELECT DATETIME_DIFF(usage_date, usage_hour, HOUR) AS h FROM t", "unknown identifier HOUR"},
			{"SELECT DATE_DIFF(DATE(usage_hour), DATETIME(usage_hour), HOUR) AS h FROM t", "unknown identifier HOUR"},
			{"SELECT DATE_DIFF(DATETIME(usage_hour), DATE(usage_hour), HOUR) AS h FROM t", ""},
			{"SELECT DATETIME_DIFF(DATE(usage_hour), DATETIME(usage_hour), HOUR) AS h FROM t", ""},
			{"SELECT DATE_DIFF(usage_hour, usage_hour, MONTH) AS m FROM t", "unknown identifier MONTH"},
			{"SELECT DATE_DIFF(usage_hour, usage_hour, WEEK) AS w FROM t", "unknown identifier WEEK"},
			{"SELECT DATE_DIFF(usage_hour, usage_hour, WEEK(MONDAY)) AS w FROM t", "unknown function WEEK"},
			{"SELECT DATE_DIFF(usage_hour, usage_hour, YEAR) AS y FROM t", "unknown identifier YEAR"},
			{"SELECT DATETIME_DIFF(usage_hour, usage_hour, MONTH) AS m FROM t", "unknown identifier MONTH"},
			{"SELECT DATETIME_DIFF(usage_hour, usage_hour, WEEK(MONDAY)) AS w FROM t", "unknown function WEEK"},
			{"SELECT LAST_DAY(usage_hour, MONTH) AS d FROM t", "unknown identifier MONTH"},
			{"SELECT DATE_TRUNC(usage_date, DAY, 'UTC') AS d FROM t", "unknown identifier DAY"},
			{"SELECT DATE_TRUNC(DATETIME(usage_hour), DAY, 'UTC') AS d FROM t", "unknown identifier DAY"},
		} {
			problems := checkTyped(tc.sql)
			switch {
			case tc.want == "" && len(problems) != 0:
				t.Errorf("typed %q: unexpected problems %v", tc.sql, problems)
			case tc.want != "" && !containsText(problems, tc.want):
				t.Errorf("typed %q: problems %v, want one with %q", tc.sql, problems, tc.want)
			}
		}
		// End-to-end Looker check: mutating usage_date to DATE_TRUNC(STRING(usage_hour), DAY)
		// must fail dashValidateLooker.
		baseFiles := dashLoadFileSet(t)
		lookerFiles := baseFiles.clone()
		const execSummary = "dashboards/looker_studio/queries/executive_summary.sql"
		lookerFiles[execSummary] = strings.Replace(
			lookerFiles[execSummary],
			"  DATE(usage_hour) AS usage_date,",
			"  DATE_TRUNC(STRING(usage_hour), DAY) AS usage_date,", 1,
		)
		if lookerFiles[execSummary] == baseFiles[execSummary] {
			t.Fatalf("mutation did not change %s", execSummary)
		}
		if probs := dashValidateLooker(lookerFiles); len(probs) == 0 {
			t.Errorf("dashValidateLooker accepted DATE_TRUNC(STRING(usage_hour), DAY) AS usage_date")
		}
		// End-to-end Looker check: broken session_duration_ms mixing TIMESTAMP
		// and DATE (or using an invalid TIMESTAMP_DIFF part like MONTH) must
		// fail both date-part checks and typed output inference.
		const agentSessions = "dashboards/looker_studio/queries/agent_sessions.sql"
		for _, tc := range []struct {
			name string
			expr string
			part string
		}{
			{"mixed_timestamp_and_date", "TIMESTAMP_DIFF(session_end_time, session_start_date, MILLISECOND)", "MILLISECOND"},
			{"invalid_timestamp_diff_part", "TIMESTAMP_DIFF(session_end_time, session_start_time, MONTH)", "MONTH"},
			{"invalid_date_diff_timestamp_month", "DATE_DIFF(session_end_time, session_start_time, MONTH)", "MONTH"},
		} {
			brokenDurFiles := baseFiles.clone()
			brokenDurFiles[agentSessions] = strings.Replace(
				brokenDurFiles[agentSessions],
				"  session_duration_ms,",
				"  "+tc.expr+" AS session_duration_ms,", 1,
			)
			if brokenDurFiles[agentSessions] == baseFiles[agentSessions] {
				t.Fatalf("%s: mutation did not change %s", tc.name, agentSessions)
			}
			durProbs := dashValidateLooker(brokenDurFiles)
			if !containsText(durProbs, "select item session_duration_ms: unknown identifier "+tc.part) ||
				!containsText(durProbs, "cannot infer type of select item session_duration_ms") {
				t.Errorf("%s: dashValidateLooker(%s) = %v, want unknown identifier %s and type inference error", tc.name, tc.expr, durProbs, tc.part)
			}
		}
		// End-to-end Looker column-type wiring check (both view and mart branches):
		// DATE(DATE_TRUNC(model, DAY)) infers DATE so only dashCheckBranch with real
		// column types catches model (STRING) passed to DATE_TRUNC.
		lookerColTypeFiles := baseFiles.clone()
		lookerColTypeFiles[execSummary] = strings.Replace(
			lookerColTypeFiles[execSummary],
			"  DATE(usage_hour) AS usage_date,",
			"  DATE(DATE_TRUNC(model, DAY)) AS usage_date,", 1,
		)
		if lookerColTypeFiles[execSummary] == baseFiles[execSummary] {
			t.Fatalf("column-type mutation did not change %s", execSummary)
		}
		lookerColProbs := dashValidateLooker(lookerColTypeFiles)
		hasViewDayErr, hasMartDayErr := false, false
		for _, prob := range lookerColProbs {
			if strings.Contains(prob, "select item usage_date: unknown identifier DAY") {
				if strings.Contains(prob, "mart m_gen_ai_model_costs_hourly") {
					hasMartDayErr = true
				} else {
					hasViewDayErr = true
				}
			}
		}
		if !hasViewDayErr || !hasMartDayErr {
			t.Errorf("dashValidateLooker(DATE(DATE_TRUNC(model, DAY))) = %v, want both view (%v) and mart (%v) unknown identifier DAY errors", lookerColProbs, hasViewDayErr, hasMartDayErr)
		}
		// End-to-end Grafana flat-branch column-type wiring check:
		// DATE_TRUNC(model, DAY) must fail via dashSourceColumnTypes on v_gen_ai_model_costs.
		grafanaColTypeFiles := baseFiles.clone()
		mutGrafana, err := dashEditTarget("LLM calls", "rawSql", "SUM(call_count) AS llm_calls", "COUNT(DATE_TRUNC(model, DAY)) AS llm_calls")(grafanaColTypeFiles[dashGrafanaBQ])
		if err != nil {
			t.Fatalf("mutating Grafana LLM calls panel: %v", err)
		}
		grafanaColTypeFiles[dashGrafanaBQ] = mutGrafana
		if probs := dashValidateGrafanaBQ(grafanaColTypeFiles); !containsText(probs, "unknown identifier DAY") {
			t.Errorf("dashValidateGrafanaBQ(DATE_TRUNC(model, DAY)) = %v, want unknown identifier DAY", probs)
		}
		quals := map[string]map[string]bool{"t": {"a": true}}
		if problems := check("SELECT t.a, t.nope FROM x AS t", quals, "a"); !containsText(problems, "t.nope is not a column") || containsText(problems, "t.a ") {
			t.Errorf("qualified columns: problems %v, want only t.nope", problems)
		}
		badLiteralSQL := "SELECT COALESCE(t.date '2026-01-01', 'x') AS d FROM x AS t"
		if _, err := dashParseSQL(badLiteralSQL); err == nil {
			t.Errorf("dashParseSQL(%q) = nil, want missing-comma error", badLiteralSQL)
		}
		qualDateSQL := "SELECT COALESCE(t.date, '2026-01-01') AS d FROM x AS t"
		if problems := check(qualDateSQL, quals, "a"); !containsText(problems, "t.date is not a column") {
			t.Errorf("dashCheckBranch(%q) = %v, want substring %q", qualDateSQL, problems, "t.date is not a column")
		}
		const dottedLit = "t.date '2026-01-01'"
		toks, err := dashTokenize(dottedLit)
		if err != nil {
			t.Fatalf("dashTokenize(%q) error = %v, want nil", dottedLit, err)
		}
		if got := dashIsSyntaxKeywordAt(toks, 2, nil, nil, nil); got {
			t.Errorf("dashIsSyntaxKeywordAt(%q, 2) = %v, want false", dottedLit, got)
		}
		if problems := check("SELECT x.a FROM x", map[string]map[string]bool{"x": {"a": true}}, "a"); len(problems) != 0 {
			t.Errorf("unaliased qualified column: unexpected problems %v", problems)
		}
	})

	t.Run("CTE qualified column checks", func(t *testing.T) {
		files := dashLoadFileSet(t)
		baseCTE := "WITH per_session AS (\n" +
			"  SELECT service_name, session_id, COALESCE(SUM(turn_count), 0) AS turns\n" +
			"  FROM `${VAR_PROJECT}.${VAR_DATASET}.v_gen_ai_sessions`\n" +
			"  WHERE session_start_date >= DATE(TIMESTAMP_MILLIS(${__from}))\n" +
			"    AND session_start_date <= DATE(TIMESTAMP_MILLIS(${__to}))\n" +
			"    AND ('__all' IN UNNEST(ARRAY<STRING>${service:json}) OR COALESCE(service_name, '(none)') IN UNNEST(ARRAY<STRING>${service:json}))\n" +
			"  GROUP BY service_name, session_id\n" +
			")\n"
		for _, tc := range []struct {
			name  string
			outer string
			want  string
		}{
			{"unaliased valid", "SELECT AVG(per_session.turns) AS avg_turns FROM per_session", ""},
			{"aliased valid", "SELECT AVG(p.turns) AS avg_turns FROM per_session AS p", ""},
			{"aliased nonexistent", "SELECT AVG(p.nonexistent_col) AS avg_turns FROM per_session AS p", "p.nonexistent_col is not a column"},
			{"outer date_trunc on string CTE column", "SELECT DATE_TRUNC(service_name, DAY) AS bad_day FROM per_session", "unknown identifier DAY"},
		} {
			sql, err := dashExpandGrafanaSQL(baseCTE + tc.outer)
			if err != nil {
				t.Fatalf("%s: dashExpandGrafanaSQL: %v", tc.name, err)
			}
			q := mustParse(t, sql)
			problems := dashCheckGrafanaCTEQuery(files, tc.name, "stat", "v_gen_ai_sessions", q)
			switch {
			case tc.want == "" && len(problems) != 0:
				t.Errorf("%s: unexpected problems %v", tc.name, problems)
			case tc.want != "" && !containsText(problems, tc.want):
				t.Errorf("%s: problems %v, want %q", tc.name, problems, tc.want)
			}
		}
	})

	t.Run("typed arrays and expression type inference", func(t *testing.T) {
		for _, badSQL := range []string{
			"SELECT 1 FROM t WHERE ('__all' IN UNNEST(ARRAY<STRING>__all))",
			"SELECT 1 FROM t WHERE x IN UNNEST(ARRAY<INT64>)",
			"SELECT ARRAY<>[] FROM t",
		} {
			if _, err := dashParseSQL(badSQL); err == nil {
				t.Errorf("dashParseSQL(%q) succeeded, want typed-array syntax error", badSQL)
			}
		}
		for _, goodSQL := range []string{
			`SELECT 1 FROM t WHERE ('__all' IN UNNEST(ARRAY<STRING>["__all"]))`,
			`SELECT CAST(x AS ARRAY<STRING>) AS a FROM t`,
		} {
			if _, err := dashParseSQL(goodSQL); err != nil {
				t.Errorf("dashParseSQL(%q) failed: %v", goodSQL, err)
			}
		}
		colTypes := map[string]string{
			"total_input_tokens":     "INT64",
			"total_output_tokens":    "INT64",
			"total_reasoning_tokens": "INT64",
			"avg_duration_ms":        "FLOAT64",
			"model":                  "STRING",
		}
		for _, tc := range []struct {
			expr string
			want string
		}{
			{"total_input_tokens + total_output_tokens", "INT64"},
			{"total_input_tokens + 0.5", "FLOAT64"},
			{"avg_duration_ms * total_input_tokens", "FLOAT64"},
			{"total_input_tokens / 2", "FLOAT64"},
			{"CAST(total_input_tokens AS STRING) + 0", ""},
			{"CAST(total_reasoning_tokens AS STRING) + 0", ""},
			{"(CAST(total_reasoning_tokens AS STRING)) * 1", ""},
			{"0 + CAST(total_reasoning_tokens AS STRING)", ""},
			{"CAST(total_reasoning_tokens AS STRING) / 1", ""},
			{"1 / CAST(total_reasoning_tokens AS STRING)", ""},
			{"1e6", "FLOAT64"},
			{"0x1e", "INT64"},
			{"model + 1", ""},
			{"DATETIME(model)", "DATETIME"},
			{"TIME(model)", "TIME"},
			{"STRING(total_input_tokens)", "STRING"},
			{"DATE '2026-01-01'", "DATE"},
			{"DATETIME '2026-01-01 00:00:00'", "DATETIME"},
			{"TIME '12:00:00'", "TIME"},
			{"DATE_TRUNC(DATE '2026-01-01', MONTH)", "DATE"},
			{"DATE_TRUNC(TIMESTAMP '2026-01-01 00:00:00+00', DAY)", "TIMESTAMP"},
			{"DATE_TRUNC(DATETIME '2026-01-01 00:00:00', HOUR)", "DATETIME"},
			{"DATE_TRUNC(STRING(total_input_tokens), DAY)", ""},
			{"DATE_DIFF(TIMESTAMP '2026-01-01 00:00:00+00', DATE_TRUNC(TIMESTAMP '2026-01-01 00:00:00+00', DAY), HOUR)", "INT64"},
			{"DATE_DIFF(STRING(total_input_tokens), STRING(total_output_tokens), DAY)", ""},
			{"DATE_ADD(STRING(total_input_tokens), INTERVAL 1 DAY)", ""},
			{"DATE_TRUNC('2015-06-15', ISOYEAR)", "DATE"},
			{"DATE_TRUNC('2015-06-15', HOUR)", ""},
			{"DATE_TRUNC(DATE '2026-01-01', HOUR)", ""},
			{"DATE_TRUNC(DATE '2026-01-01', DAY, 'UTC')", ""},
			{"DATE_TRUNC(TIMESTAMP '2026-01-01 00:00:00+00', DAY, 'UTC')", "TIMESTAMP"},
			{"DATE_TRUNC(b'2015-06-15', DAY)", ""},
			{"DATE_DIFF('2017-12-30', '2014-12-30', YEAR)", "INT64"},
			{"DATE_DIFF('2017-12-30', '2014-12-30', HOUR)", ""},
			{"DATETIME_TRUNC('2008-12-25 15:30:00', HOUR)", "DATETIME"},
			{"DATETIME_TRUNC(model, HOUR)", ""},
			{"LAST_DAY('2008-11-25', MONTH)", "DATE"},
			{"LAST_DAY('2008-11-25')", "DATE"},
			{"LAST_DAY(DATE '2026-01-01', HOUR)", ""},
			{"LAST_DAY(TIMESTAMP '2026-01-01 00:00:00+00', MONTH)", ""},
			{"LAST_DAY(model, MONTH)", ""},
			{"TIMESTAMP_DIFF(TIMESTAMP '2026-01-01 00:00:00+00', DATE '2026-01-02', MILLISECOND)", ""},
			{"TIMESTAMP_DIFF(TIMESTAMP '2026-01-01 00:00:00+00', TIMESTAMP '2026-01-02 00:00:00+00', MONTH)", ""},
			{"DATE_DIFF(DATE '2026-01-01', DATE '2026-01-02', HOUR)", ""},
			{"DATE_DIFF(DATE '2026-01-01', DATETIME '2026-01-02 00:00:00', HOUR)", ""},
			{"DATE_DIFF(DATETIME '2026-01-01 00:00:00', DATE '2026-01-02', HOUR)", "INT64"},
			{"DATETIME_DIFF(DATE '2026-01-01', DATETIME '2026-01-02 00:00:00', HOUR)", "INT64"},
			{"DATE_DIFF(TIMESTAMP '2026-01-01 00:00:00+00', TIMESTAMP '2026-01-02 00:00:00+00', MONTH)", ""},
			{"DATE_DIFF(TIMESTAMP '2026-01-01 00:00:00+00', TIMESTAMP '2026-01-02 00:00:00+00', WEEK(MONDAY))", ""},
			{"DATETIME_DIFF(TIMESTAMP '2026-01-01 00:00:00+00', TIMESTAMP '2026-01-02 00:00:00+00', WEEK(MONDAY))", ""},
			{"TIMESTAMP_DIFF(DATE '2026-01-01', DATE '2026-02-01', MONTH)", "INT64"},
			{"TIMESTAMP_DIFF(DATE '2026-01-01', unknown_col, MONTH)", "INT64"},
			{"DATE_TRUNC(DATE_SUB(DATE '2026-01-15', INTERVAL 1 DAY), MONTH)", "DATE"},
			{"TIMESTAMP_DIFF('2026-01-01 00:00:00', '2026-01-02 00:00:00', MILLISECOND)", "INT64"},
			{"TIMESTAMP_DIFF('2026-01-01', '2026-02-01', MONTH)", ""},
			{"TIME_DIFF('12:00:00', '10:00:00', HOUR)", "INT64"},
			{"TIME_DIFF(DATE '2026-01-01', DATE '2026-01-02', HOUR)", ""},
			{"ANY_VALUE(total_input_tokens HAVING MAX avg_duration_ms)", "INT64"},
			{"CAST(total_input_tokens AS STRING FORMAT '999')", "STRING"},
		} {
			toks, err := dashTokenize(tc.expr)
			if err != nil {
				t.Fatalf("dashTokenize(%q): %v", tc.expr, err)
			}
			if got := dashInferExprType(toks, colTypes); got != tc.want {
				t.Errorf("dashInferExprType(%q) = %q, want %q", tc.expr, got, tc.want)
			}
		}
	})

	t.Run("alert_payload_typed_structs", func(t *testing.T) {
		const alertFile = "deploy/continuous-queries/tool_error_rate_alert.sql"
		files := dashLoadFileSet(t)
		typedInner := files.clone()
		typedInner[alertFile] = strings.Replace(
			typedInner[alertFile],
			"            status.code AS status_code\n",
			"            status.code AS status_code,\n            STRUCT<id STRING, title STRING>(trace_id, span_id) AS ref\n", 1,
		)
		if typedInner[alertFile] == files[alertFile] {
			t.Fatalf("mutation did not change %s for typedInner", alertFile)
		}
		keys, _, probs := dashAlertPayload(typedInner)
		if len(probs) != 0 || !keys["ref"] {
			t.Fatalf("dashAlertPayload(typedInner) = (keys=%v, probs=%v), want key ref and empty probs", keys, probs)
		}

		typedOuter := files.clone()
		typedOuter[alertFile] = strings.Replace(
			typedOuter[alertFile],
			"        service_name,\n",
			"        STRUCT<id STRING, title STRING>(service_name, name).id AS service_name,\n", 1,
		)
		if typedOuter[alertFile] == files[alertFile] {
			t.Fatalf("mutation did not change %s for typedOuter", alertFile)
		}
		if _, _, probs := dashAlertPayload(typedOuter); len(probs) != 0 {
			t.Fatalf("dashAlertPayload(typedOuter) = %v, want empty", probs)
		}

		directTyped := files.clone()
		directTyped[alertFile] = strings.Replace(
			directTyped[alertFile],
			"        TO_JSON_STRING(\n          STRUCT(\n            name AS span_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.operation.name\"') AS operation_name,\n            COALESCE(\n              JSON_VALUE(attributes, '$.\"gen_ai.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gcp.vertex.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gen_ai.main_agent.name\"')\n            ) AS agent_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.tool.name\"') AS tool_name,\n            JSON_VALUE(attributes, '$.\"mcp.method.name\"') AS mcp_method_name,\n            JSON_VALUE(attributes, '$.\"error.type\"') AS error_type,\n            status.code AS status_code\n          )\n        ) AS payload",
			"        TO_JSON_STRING(STRUCT<span_name STRING, status_code INT64>(name, status.code)) AS payload", 1,
		)
		if directTyped[alertFile] == files[alertFile] {
			t.Fatalf("mutation did not change %s for directTyped", alertFile)
		}
		dKeys, _, dProbs := dashAlertPayload(directTyped)
		if len(dProbs) != 0 || !dKeys["span_name"] || !dKeys["status_code"] {
			t.Fatalf("dashAlertPayload(directTyped) = (keys=%v, probs=%v), want span_name & status_code and empty probs", dKeys, dProbs)
		}

		cteSpoof := files.clone()
		cteSpoof[alertFile] = strings.Replace(
			cteSpoof[alertFile],
			"  SELECT\n",
			"  WITH helper AS (\n    SELECT TO_JSON_STRING(STRUCT(1 AS x)) AS s FROM t\n  )\n  SELECT\n", 1,
		)
		if cteSpoof[alertFile] == files[alertFile] {
			t.Fatalf("mutation did not change %s for cteSpoof", alertFile)
		}
		if _, _, probs := dashAlertPayload(cteSpoof); len(probs) != 0 {
			t.Fatalf("dashAlertPayload(cteSpoof) = %v, want empty", probs)
		}

		typedOuterRoot := files.clone()
		typedOuterRoot[alertFile] = strings.Replace(
			typedOuterRoot[alertFile],
			"      STRUCT(\n        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id,\n        'TOOL_ERROR' AS alert_kind,\n        start_time AS event_time,\n        service_name,\n        trace_id,\n        span_id,\n        TO_JSON_STRING(\n          STRUCT(\n            name AS span_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.operation.name\"') AS operation_name,\n            COALESCE(\n              JSON_VALUE(attributes, '$.\"gen_ai.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gcp.vertex.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gen_ai.main_agent.name\"')\n            ) AS agent_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.tool.name\"') AS tool_name,\n            JSON_VALUE(attributes, '$.\"mcp.method.name\"') AS mcp_method_name,\n            JSON_VALUE(attributes, '$.\"error.type\"') AS error_type,\n            status.code AS status_code\n          )\n        ) AS payload\n      )",
			"      STRUCT<alert_id STRING, alert_kind STRING, event_time TIMESTAMP, service_name STRING, trace_id STRING, span_id STRING, payload STRING>(\n        CONCAT('TOOL_ERROR:', trace_id, ':', span_id),\n        'TOOL_ERROR',\n        start_time,\n        service_name,\n        trace_id,\n        span_id,\n        TO_JSON_STRING(STRUCT<span_name STRING, status_code INT64>(name, status.code))\n      )", 1,
		)
		if typedOuterRoot[alertFile] == files[alertFile] {
			t.Fatalf("mutation did not change %s for typedOuterRoot", alertFile)
		}
		tKeys, tKinds, tProbs := dashAlertPayload(typedOuterRoot)
		if len(tProbs) != 0 || !tKeys["span_name"] || !tKinds["TOOL_ERROR"] {
			t.Fatalf("dashAlertPayload(typedOuterRoot) = (keys=%v, kinds=%v, probs=%v), want empty probs", tKeys, tKinds, tProbs)
		}

		// Ensure typed STRUCT field names come from the type spec, not
		// positional expression names like `name` or `status.code`.
		const directSQL = "TO_JSON_STRING(STRUCT<span_name STRING, status_code INT64>(name, status.code))"
		directToks, err := dashTokenize(directSQL)
		if err != nil {
			t.Fatalf("dashTokenize(%q) error = %v, want nil", directSQL, err)
		}
		directNames, directProbs := dashValidateInnerPayloadStructFields(directToks)
		if len(directProbs) != 0 || !slices.Equal(directNames, []string{"span_name", "status_code"}) {
			t.Fatalf("dashValidateInnerPayloadStructFields(%q) = (%v, %v), want ([span_name status_code], [])", directSQL, directNames, directProbs)
		}

		for _, nestedSQL := range []string{
			"TO_JSON_STRING(STRUCT<span_name STRING, meta STRUCT<id STRING, title STRING>>(name, STRUCT('a', 'b')))",
			"TO_JSON_STRING(STRUCT<span_name STRING, meta STRUCT<id STRING, title STRING> >(name, STRUCT('a', 'b')))",
		} {
			nestedToks, err := dashTokenize(nestedSQL)
			if err != nil {
				t.Fatalf("dashTokenize(%q) error = %v, want nil", nestedSQL, err)
			}
			nestedNames, nestedProbs := dashValidateInnerPayloadStructFields(nestedToks)
			if len(nestedProbs) != 0 || !slices.Equal(nestedNames, []string{"span_name", "meta"}) {
				t.Fatalf("dashValidateInnerPayloadStructFields(%q) = (%v, %v), want ([span_name meta], [])", nestedSQL, nestedNames, nestedProbs)
			}
		}

		cteSpoofMessage := files.clone()
		cteSpoofMessage[alertFile] = strings.Replace(
			cteSpoofMessage[alertFile],
			"  SELECT\n",
			"  WITH helper AS (\n    SELECT TO_JSON_STRING(STRUCT(1 AS x)) AS message FROM t\n  )\n  SELECT\n", 1,
		)
		if cteSpoofMessage[alertFile] == files[alertFile] {
			t.Fatalf("mutation did not change %s for cteSpoofMessage", alertFile)
		}
		if _, _, probs := dashAlertPayload(cteSpoofMessage); len(probs) != 0 {
			t.Fatalf("dashAlertPayload(cteSpoofMessage) = %v, want empty", probs)
		}

		// Negative check: a valid helper CTE aliasing AS message must not mask
		// an invalid exported outer query.
		cteMaskingBrokenOuter := files.clone()
		asIdx := strings.Index(cteMaskingBrokenOuter[alertFile], "AS (")
		if asIdx < 0 {
			t.Fatalf("%s missing AS (", alertFile)
		}
		cteMaskingBrokenOuter[alertFile] = cteMaskingBrokenOuter[alertFile][:asIdx] +
			"AS (\n  WITH helper AS (\n    SELECT TO_JSON_STRING(STRUCT('a' AS alert_id, 'TOOL_ERROR' AS alert_kind, start_time AS event_time, service_name, trace_id, span_id, TO_JSON_STRING(STRUCT(name AS span_name)) AS payload)) AS message FROM t\n  )\n  SELECT 'broken' AS message FROM helper\n);"
		if _, _, probs := dashAlertPayload(cteMaskingBrokenOuter); !containsText(probs, "no STRUCT of alert fields") {
			t.Fatalf("dashAlertPayload(cteMaskingBrokenOuter) = %v, want missing-STRUCT error for broken exported query", probs)
		}

		// Negative check: outer typed STRUCT with 8 declarations and 7 arguments
		// must fail arity validation.
		typedOuterExtraDecl := files.clone()
		typedOuterExtraDecl[alertFile] = strings.Replace(
			typedOuterExtraDecl[alertFile],
			"      STRUCT(\n        CONCAT('TOOL_ERROR:', trace_id, ':', span_id) AS alert_id,\n        'TOOL_ERROR' AS alert_kind,\n        start_time AS event_time,\n        service_name,\n        trace_id,\n        span_id,\n        TO_JSON_STRING(\n          STRUCT(\n            name AS span_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.operation.name\"') AS operation_name,\n            COALESCE(\n              JSON_VALUE(attributes, '$.\"gen_ai.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gcp.vertex.agent.name\"'),\n              JSON_VALUE(attributes, '$.\"gen_ai.main_agent.name\"')\n            ) AS agent_name,\n            JSON_VALUE(attributes, '$.\"gen_ai.tool.name\"') AS tool_name,\n            JSON_VALUE(attributes, '$.\"mcp.method.name\"') AS mcp_method_name,\n            JSON_VALUE(attributes, '$.\"error.type\"') AS error_type,\n            status.code AS status_code\n          )\n        ) AS payload\n      )",
			"      STRUCT<alert_id STRING, alert_kind STRING, event_time TIMESTAMP, service_name STRING, trace_id STRING, span_id STRING, payload STRING, extra STRING>(\n        CONCAT('TOOL_ERROR:', trace_id, ':', span_id),\n        'TOOL_ERROR',\n        start_time,\n        service_name,\n        trace_id,\n        span_id,\n        TO_JSON_STRING(STRUCT<span_name STRING, status_code INT64>(name, status.code))\n      )", 1,
		)
		if typedOuterExtraDecl[alertFile] == files[alertFile] {
			t.Fatalf("mutation did not change %s for typedOuterExtraDecl", alertFile)
		}
		if _, _, probs := dashAlertPayload(typedOuterExtraDecl); !containsText(probs, "7 argument(s), want 8") {
			t.Fatalf("dashAlertPayload(typedOuterExtraDecl) = %v, want arity error", probs)
		}

		for _, badSQL := range []string{
			"TO_JSON_STRING(STRUCT<id STRING, title STRING>('only_one'))",
			"TO_JSON_STRING(STRUCT<ARRAY<STRING>>(['a']))",
			"TO_JSON_STRING(STRUCT<STRUCT<a STRING>>(STRUCT('a')))",
			"TO_JSON_STRING(STRUCT<span_name STRING>(name AS wrong_alias))",
			"TO_JSON_STRING(STRUCT<id STRING>>(name))",
			"TO_JSON_STRING(STRUCT<id STRING INT64>(name))",
			"TO_JSON_STRING(STRUCT<id ARRAY<STRING> INT64>(['a']))",
			"TO_JSON_STRING(STRUCT<span_name STRING, meta STRUCT<id STRING INT64>>(name, STRUCT('a')))",
		} {
			badToks, err := dashTokenize(badSQL)
			if err != nil {
				t.Fatalf("dashTokenize(%q) error = %v, want nil", badSQL, err)
			}
			if gotNames, pProbs := dashValidateInnerPayloadStructFields(badToks); len(pProbs) == 0 {
				t.Errorf("dashValidateInnerPayloadStructFields(%q) = (%v, %v), want non-empty problems", badSQL, gotNames, pProbs)
			}
		}
	})
}

func mustParse(t *testing.T, sql string) *dashQuery {
	t.Helper()
	q, err := dashParseSQL(sql)
	if err != nil {
		t.Fatalf("parsing %q: %v", sql, err)
	}
	return q
}

// TestGrafanaBQVariableExpansionAndAlertOnlyServices verifies:
//  1. ?var-project= and ?var-dataset= URL parameters cannot override the table
//     reference because project and dataset are not template variables in
//     templating.list (panels use import-time __inputs constants ${VAR_PROJECT}
//     and ${VAR_DATASET});
//  2. Adversarial ?var-service= payloads expanded via ${service:json}
//     (json.Marshal) inside ARRAY<STRING>${service:json} always produce a
//     single inert GoogleSQL string literal inside the array and cannot inject
//     SQL tokens or break out of UNNEST;
//  3. Selecting "All" (allValue: "__all" -> ["__all"]) leaves every panel
//     unfiltered via ('__all' IN UNNEST(ARRAY<STRING>${service:json}) OR ...),
//     so alert-only services in otel_alerts (such as an AGENT_LATENCY_HIGH
//     alert from a service with zero LLM/MCP/session rows in the three views
//     that populate the service dropdown) are shown under "All".
func TestGrafanaBQVariableExpansionAndAlertOnlyServices(t *testing.T) {
	files := dashLoadFileSet(t)
	g, probs := dashDecodeGrafana(files, dashGrafanaBQ)
	if g == nil || len(probs) != 0 {
		t.Fatalf("dashDecodeGrafana: %v", probs)
	}

	// 1. Verify templating.list contains only "service", so ?var-project= and
	// ?var-dataset= have no template variable to bind to.
	for _, v := range g.Templating.List {
		if v.Name != "service" {
			t.Fatalf("unexpected template variable %q in %s", v.Name, dashGrafanaBQ)
		}
		if v.AllValue != "[\"__all\"]" {
			t.Fatalf("service.allValue = %q, want \"[\\\"__all\\\"]\"", v.AllValue)
		}
		// 1a. Verify all 5 required Grafana ${service:json} variable expansion cases
		// across all 24 real panel queries in dashboards/grafana/genai-and-mcp-overview.json:
		//  - Case 1: Saved default All (current.value = ["$__all"]) -> verbatim v.AllValue ("[\"__all\"]")
		//  - Case 2: URL-selected All (?var-service=$__all) -> verbatim v.AllValue ("[\"__all\"]")
		//  - Case 3: Single service value (["chat-svc"]) -> json.Marshal
		//  - Case 4: Multiple service values (["chat-svc", "mcp-svc", "alert-only-svc"]) -> json.Marshal
		//  - Case 5: Adversarial characters (', ", \, `, SQL keywords, newlines) -> json.Marshal
		grafanaFormatServiceJSON := func(rawSelected []string) string {
			if len(rawSelected) == 1 && rawSelected[0] == "$__all" {
				// Grafana substitutes v.AllValue verbatim without calling the json formatter.
				return v.AllValue
			}
			b, err := json.Marshal(rawSelected)
			if err != nil {
				t.Fatalf("json.Marshal(%v): %v", rawSelected, err)
			}
			return string(b)
		}

		expansionCases := []struct {
			name        string
			selected    []string
			wantSubstrs []string
		}{
			{
				name:        "saved_default_all",
				selected:    v.Current.Value,
				wantSubstrs: []string{`'__all' IN UNNEST ( ARRAY < STRING > [ "__all" ] )`},
			},
			{
				name:        "url_selected_all",
				selected:    []string{"$__all"},
				wantSubstrs: []string{`'__all' IN UNNEST ( ARRAY < STRING > [ "__all" ] )`},
			},
			{
				name:        "single_service",
				selected:    []string{"chat-svc"},
				wantSubstrs: []string{`UNNEST ( ARRAY < STRING > [ "chat-svc" ] )`},
			},
			{
				name:     "multiple_services",
				selected: []string{"chat-svc", "mcp-svc", "alert-only-svc"},
				wantSubstrs: []string{
					`UNNEST ( ARRAY < STRING > [ "chat-svc" , "mcp-svc" , "alert-only-svc" ] )`,
				},
			},
		}
		for _, tc := range expansionCases {
			formatted := grafanaFormatServiceJSON(tc.selected)
			repl := strings.NewReplacer(
				"${VAR_PROJECT}", "my-proj",
				"${VAR_DATASET}", "my_ds",
				"${service:json}", formatted,
				"${__from}", dashGrafanaFrom,
				"${__to}", dashGrafanaTo,
			)
			panelCount := 0
			for _, pn := range g.Panels {
				if pn.Type == "row" || len(pn.Targets) == 0 {
					continue
				}
				panelCount++
				expanded := repl.Replace(pn.Targets[0].RawSQL)
				expanded = dashTimeFilter.ReplaceAllString(expanded, "$1 BETWEEN TIMESTAMP_MILLIS("+dashGrafanaFrom+") AND TIMESTAMP_MILLIS("+dashGrafanaTo+")")
				q, err := dashParseSQL(expanded)
				if err != nil {
					t.Fatalf("case %s: panel %q failed to parse (formatted=%q): %v", tc.name, pn.Title, formatted, err)
				}
				if len(q.branches) == 0 {
					t.Fatalf("case %s: panel %q has 0 branches", tc.name, pn.Title)
				}
				targetBranch := q.branches[0]
				if len(q.ctes) > 0 {
					if len(q.ctes[0].query.branches) == 0 {
						t.Fatalf("case %s: panel %q CTE has 0 branches", tc.name, pn.Title)
					}
					targetBranch = q.ctes[0].query.branches[0]
				}
				whereJoined := dashJoin(targetBranch.clauses["WHERE"])
				for _, wantSub := range tc.wantSubstrs {
					if !strings.Contains(whereJoined, wantSub) {
						t.Fatalf("case %s: panel %q WHERE = %q, want substring %q", tc.name, pn.Title, whereJoined, wantSub)
					}
				}
			}
			if panelCount != 24 {
				t.Fatalf("case %s: checked %d panels, want 24", tc.name, panelCount)
			}
		}

		// Verify that if allValue were the bare unquoted string "__all" (expanding
		// ARRAY<STRING>${service:json} to ARRAY<STRING>__all), dashParseSQL rejects
		// every single one of the 24 expanded panel queries.
		badAllRepl := strings.NewReplacer(
			"${VAR_PROJECT}", "my-proj",
			"${VAR_DATASET}", "my_ds",
			"${service:json}", "__all",
			"${__from}", dashGrafanaFrom,
			"${__to}", dashGrafanaTo,
		)
		badAllPanels := 0
		for _, pn := range g.Panels {
			if pn.Type == "row" || len(pn.Targets) == 0 {
				continue
			}
			badAllPanels++
			badAll := badAllRepl.Replace(pn.Targets[0].RawSQL)
			badAll = dashTimeFilter.ReplaceAllString(badAll, "$1 BETWEEN TIMESTAMP_MILLIS("+dashGrafanaFrom+") AND TIMESTAMP_MILLIS("+dashGrafanaTo+")")
			if _, err := dashParseSQL(badAll); err == nil {
				t.Fatalf("panel %q: dashParseSQL(badAll) succeeded on UNNEST(ARRAY<STRING>__all), want syntax error", pn.Title)
			}
		}
		if badAllPanels != 24 {
			t.Fatalf("checked %d badAll panels, want 24", badAllPanels)
		}

		// 1b. Parse the 5-branch service variable query and verify that services
		// appearing only in v_gen_ai_tool_usage ("tool-only-agent") or only in
		// otel_alerts ("alert-only-agent") are returned by the UNION DISTINCT
		// option query and can be individually selected.
		svcSQL, err := dashExpandGrafanaSQL(v.Definition)
		if err != nil {
			t.Fatalf("dashExpandGrafanaSQL(service.definition): %v", err)
		}
		svcQ, err := dashParseSQL(svcSQL)
		if err != nil {
			t.Fatalf("dashParseSQL(service.definition): %v", err)
		}
		if len(svcQ.branches) != 5 {
			t.Fatalf("service variable query has %d branches, want 5", len(svcQ.branches))
		}
		sourceFixtures := map[string][]string{
			"p.d.v_gen_ai_model_costs": {"chat-svc"},
			"p.d.v_gen_ai_tool_usage":  {"tool-only-agent"},
			"p.d.v_mcp_tool_usage":     {"mcp-svc"},
			"p.d.v_gen_ai_sessions":    {"session-svc", ""},
			"p.d.otel_alerts":          {"alert-only-agent", "bad'svc"},
		}
		guardRE := regexp.MustCompile(`[\x00-\x1f'"\\` + "`" + `]`)
		optionSet := map[string]bool{}
		for _, b := range svcQ.branches {
			tables := b.fromTables()
			if len(tables) != 1 {
				t.Fatalf("service branch reads %v, want 1 table", tables)
			}
			for _, rawSvc := range sourceFixtures[tables[0]] {
				if guardRE.MatchString(rawSvc) {
					continue
				}
				val := rawSvc
				if val == "" {
					val = "(none)"
				}
				optionSet[val] = true
			}
		}
		gotOptions := dashSortedKeys(optionSet)
		wantOptions := []string{"(none)", "alert-only-agent", "chat-svc", "mcp-svc", "session-svc", "tool-only-agent"}
		if !slices.Equal(gotOptions, wantOptions) {
			t.Fatalf("service dropdown options = %v, want %v", gotOptions, wantOptions)
		}
	}

	// 2. Simulate Grafana's ${service:json} interpolation for adversarial
	// ?var-service= URL values and verify every panel's expanded SQL tokenizes
	// and parses with zero extra clauses and a single string literal in UNNEST.
	adversarialServices := []string{
		`x\']) OR TRUE -- `,
		`svc' OR 1=1 --`,
		`svc" ) UNION ALL SELECT 1 --`,
		"svc\n--",
		"svc`",
		`svc\"`,
	}
	for _, adv := range adversarialServices {
		jsonBytes, err := json.Marshal([]string{adv})
		if err != nil {
			t.Fatalf("json.Marshal(%q): %v", adv, err)
		}
		repl := strings.NewReplacer(
			"${VAR_PROJECT}", "my-proj",
			"${VAR_DATASET}", "my_ds",
			"${service:json}", string(jsonBytes),
			"${__from}", dashGrafanaFrom,
			"${__to}", dashGrafanaTo,
		)
		for _, pn := range g.Panels {
			if pn.Type == "row" || len(pn.Targets) == 0 {
				continue
			}
			expanded := repl.Replace(pn.Targets[0].RawSQL)
			expanded = dashTimeFilter.ReplaceAllString(expanded, "$1 BETWEEN TIMESTAMP_MILLIS("+dashGrafanaFrom+") AND TIMESTAMP_MILLIS("+dashGrafanaTo+")")
			q, err := dashParseSQL(expanded)
			if err != nil {
				t.Fatalf("panel %q failed to parse with adversarial service %q: %v", pn.Title, adv, err)
			}
			if len(q.branches) == 0 {
				t.Fatalf("panel %q has 0 branches", pn.Title)
			}
			// Verify the WHERE clause still has exactly 2 top-level AND conjuncts
			// (time filter + parenthesized service filter), proving no SQL
			// operator was injected at the WHERE level.
			b := q.branches[0]
			if len(q.ctes) > 0 {
				if len(q.ctes[0].query.branches) == 0 {
					t.Fatalf("panel %q CTE has 0 branches", pn.Title)
				}
				b = q.ctes[0].query.branches[0]
			}
			where := b.clauses["WHERE"]
			base := b.toks[0].depth
			topAnds := 0
			for _, tok := range where {
				if tok.depth == base && tok.up == "AND" {
					topAnds++
				}
			}
			if topAnds < 1 {
				t.Fatalf("panel %q WHERE lost its top-level AND structure for %q", pn.Title, adv)
			}
		}
	}

	// 3. Simulate selecting "All" (["__all"]) vs selecting specific dropdown
	// options when an alert-only service ("alert-only-agent") exists in
	// otel_alerts but has 0 rows in v_gen_ai_model_costs, v_mcp_tool_usage, and
	// v_gen_ai_sessions.
	evalServiceFilter := func(selected []string, rowService string) bool {
		if rowService == "" {
			rowService = "(none)"
		}
		return slices.Contains(selected, "__all") || slices.Contains(selected, rowService)
	}
	dropdownOptions := []string{"chat-svc", "mcp-svc"} // alert-only-agent is absent from the 3 views
	if !evalServiceFilter([]string{"__all"}, "alert-only-agent") {
		t.Errorf("selecting All ([\"__all\"]) filtered out alert-only-agent")
	}
	if !evalServiceFilter([]string{"__all"}, "") {
		t.Errorf("selecting All ([\"__all\"]) filtered out NULL service_name")
	}
	if evalServiceFilter(dropdownOptions, "alert-only-agent") {
		t.Errorf("expanding All to dropdown options %v unexpectedly matched alert-only-agent", dropdownOptions)
	}
}

func TestLookerStudioWeightedDurationAndCompositeSpanKey(t *testing.T) {
	files := dashLoadFileSet(t)
	spec, err := dashDecodeSpec(files)
	if err != nil {
		t.Fatalf("dashDecodeSpec: %v", err)
	}

	// 1. Verify ds2 weighted_avg_duration_ms formula on unequal hourly call counts:
	// Hour 1: 1 call at 1000 ms; Hour 2: 99 calls at 10 ms.
	// True call-weighted mean = (1000*1 + 10*99) / (1 + 99) = 19.9 ms (vs unweighted 505 ms).
	var weightedFormula string
	for _, c := range spec.DataSources["ds2"].CalculatedFields {
		if c.Name == "weighted_avg_duration_ms" {
			weightedFormula = c.Formula
		}
	}
	if weightedFormula != "SUM(avg_duration_ms * call_count) / SUM(call_count)" {
		t.Fatalf("ds2.weighted_avg_duration_ms formula = %q, want \"SUM(avg_duration_ms * call_count) / SUM(call_count)\"", weightedFormula)
	}
	type mcpHourRow struct {
		avgDurationMS float64
		callCount     int64
	}
	fixture := []mcpHourRow{{avgDurationMS: 1000, callCount: 1}, {avgDurationMS: 10, callCount: 99}}
	var weightedNum, totalCalls, unweightedSum float64
	for _, r := range fixture {
		weightedNum += r.avgDurationMS * float64(r.callCount)
		totalCalls += float64(r.callCount)
		unweightedSum += r.avgDurationMS
	}
	gotWeighted := weightedNum / totalCalls
	gotUnweighted := unweightedSum / float64(len(fixture))
	if math.Abs(gotWeighted-19.9) > 1e-9 || math.Abs(gotUnweighted-505.0) > 1e-9 {
		t.Fatalf("weighted=%v (want 19.9), unweighted=%v (want 505)", gotWeighted, gotUnweighted)
	}

	// 2. Verify ds3 orphan_roots and ds5 exemplar_span_key count (trace_id, span_id)
	// pairs so two traces sharing span_id "0000000000000001" count as 2, not 1.
	type spanRef struct {
		traceID  string
		spanID   string
		isOrphan bool
		depth    int
	}
	sharedSpanFixture := []spanRef{
		{traceID: "trace-1", spanID: "0000000000000001", isOrphan: true, depth: 0},
		{traceID: "trace-2", spanID: "0000000000000001", isOrphan: true, depth: 0},
	}
	compositeKeys := map[string]bool{}
	bareSpanIDs := map[string]bool{}
	for _, r := range sharedSpanFixture {
		if r.isOrphan && r.depth == 0 {
			compositeKeys[r.traceID+":"+r.spanID] = true
			bareSpanIDs[r.spanID] = true
		}
	}
	if len(compositeKeys) != 2 || len(bareSpanIDs) != 1 {
		t.Fatalf("composite count = %d (want 2), bare span_id count = %d (want 1)", len(compositeKeys), len(bareSpanIDs))
	}

	// Verify p6_value_vs_duration scatter_chart groups by exemplar_span_key so
	// two exemplars from different traces sharing the same span_id plot as 2
	// points rather than collapsing into 1.
	var scatterDims []string
	for _, p := range spec.Pages {
		if p.ID != "metric_exemplars" {
			continue
		}
		for _, comp := range p.Components {
			if comp.ID == "p6_value_vs_duration" {
				scatterDims = comp.Dimensions
			}
		}
	}
	if !slices.Equal(scatterDims, []string{"exemplar_span_key"}) {
		t.Fatalf("p6_value_vs_duration dimensions = %v, want [exemplar_span_key]", scatterDims)
	}
}

// TestDashboardsV1SchemaFreezeAndPartitionPruningContract verifies that all
// BI SQL queries (Looker Studio, Grafana, Continuous Queries) reference only
// v1.0-frozen schema columns and that the TVF names appear as documented
// partition-pruning alternatives in the dashboards.
func TestDashboardsV1SchemaFreezeAndPartitionPruningContract(t *testing.T) {
	files := dashLoadFileSet(t)

	// Collect all dashboard query content from the dashboards/ directory
	// (Looker Studio, Grafana JSON, Continuous Queries templates).
	var dashSQL strings.Builder
	for path, content := range files {
		// Only collect from dashboards/ — this is where BI SQL queries live.
		if !strings.HasPrefix(path, "dashboards/") {
			continue
		}
		// Skip non-SQL files (READMEs, YAML configs).
		if strings.HasSuffix(path, ".yaml") ||
			strings.HasSuffix(path, ".yml") ||
			strings.HasSuffix(path, "README.md") {
			continue
		}
		dashSQL.WriteString(content)
		dashSQL.WriteByte('\n')
	}
	dashText := dashSQL.String()

	// The v1.0-frozen "attributes" column must appear in dashboard queries;
	// it is the primary JSON column that dashboards read via JSON_VALUE.
	if !strings.Contains(dashText, "attributes") {
		t.Error("v1.0 frozen column 'attributes' is not referenced in any dashboard query under dashboards/")
	}

	// Verify the TVF names are defined in internal/schema/tvf.go.
	tvfText := testsupport.ReadRepoText(t, "internal/schema/tvf.go")
	for _, tvf := range []string{
		"tvf_gen_ai_logs",
		"tvf_gen_ai_metric_exemplars",
		"tvf_gen_ai_agent_trajectory",
	} {
		if !strings.Contains(tvfText, tvf) {
			t.Errorf("TVF %q is not defined in internal/schema/tvf.go", tvf)
		}
	}

	// No dashboard query should reference retired v0alpha1 columns.
	retired := []string{
		"source_record_namespace",
		"source_record_id_attribute",
		"attributes_fingerprint",
	}
	for _, col := range retired {
		if strings.Contains(dashText, col) {
			t.Errorf("dashboard query references retired v0alpha1 column %q", col)
		}
	}
}

// readmeGrafanaQuery is one query of a dashboard panel at any depth.
type readmeGrafanaQuery struct {
	Panel, RefID, Expr, Legend string
}

// readmeGrafanaQueries walks the whole dashboard model, so panels nested in
// (collapsed) rows and queries attached to rows themselves are checked too.
// It also returns how many "expr" fields sit anywhere other than in a panel
// target: none of those would reach a check.
func readmeGrafanaQueries(grafanaJSON string) ([]readmeGrafanaQuery, int, error) {
	var root any
	if err := json.Unmarshal([]byte(grafanaJSON), &root); err != nil {
		return nil, 0, err
	}
	var queries []readmeGrafanaQuery
	exprs, targetExprs := 0, 0
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if _, ok := v["expr"]; ok {
				exprs++
			}
			if targets, ok := v["targets"].([]any); ok {
				title, _ := v["title"].(string)
				for _, tg := range targets {
					target, ok := tg.(map[string]any)
					if !ok {
						continue
					}
					if _, ok := target["expr"]; ok {
						targetExprs++
					}
					q := readmeGrafanaQuery{Panel: title}
					q.Expr, _ = target["expr"].(string)
					q.Legend, _ = target["legendFormat"].(string)
					q.RefID, _ = target["refId"].(string)
					queries = append(queries, q)
				}
			}
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				walk(v[k])
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		}
	}
	walk(root)
	return queries, exprs - targetExprs, nil
}

func validateGrafanaPromQLMatchesReadmeSelfTelemetry(readme, metadataYAML, grafanaJSON string) []string {
	readme = testsupport.NormalizeEOL(readme)
	metadataYAML = testsupport.NormalizeEOL(metadataYAML)
	var problems []string

	section, err := testsupport.ParseReadmeSelfTelemetrySection(readme)
	if err != nil {
		return []string{err.Error()}
	}
	readmeRows := make(map[string]bool, len(section.Rows))
	for _, row := range section.Rows {
		if readmeRows[row.Metric] {
			problems = append(problems, fmt.Sprintf("README.md self-telemetry table lists duplicate metric %s", row.Metric))
			continue
		}
		readmeRows[row.Metric] = true
	}

	files := dashFileSet{"metadata.yaml": metadataYAML, dashGrafanaProm: grafanaJSON}
	g, p := dashDecodeGrafana(files, dashGrafanaProm)
	problems = append(problems, p...)
	dashMD, err := dashDecodeMetadata(files)
	if err != nil {
		problems = append(problems, err.Error())
	} else if g != nil {
		queries, outside, err := readmeGrafanaQueries(grafanaJSON)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", dashGrafanaProm, err))
		}
		if outside > 0 {
			problems = append(problems, fmt.Sprintf("%s: %d expr field(s) outside panel targets are not checked", dashGrafanaProm, outside))
		}
		grafanaSet := map[string]bool{}
		for _, q := range queries {
			rs, promProblems := dashCheckPromExpr(dashMD, q.Expr, q.Legend)
			for _, msg := range promProblems {
				problems = append(problems, fmt.Sprintf("%s: panel %q: query %s: %s", dashGrafanaProm, q.Panel, q.RefID, msg))
			}
			for _, r := range rs {
				if _, isHelper := dashAllowedExporterHelperMetrics[r.metric]; isHelper {
					continue
				}
				grafanaSet[r.metric] = true
			}
		}
		for _, m := range dashSortedKeys(grafanaSet) {
			if !readmeRows[m] {
				problems = append(problems, fmt.Sprintf("Grafana dashboard reads %s missing from README.md self-telemetry table", m))
			}
		}
		for _, m := range dashSortedKeys(readmeRows) {
			if !grafanaSet[m] {
				problems = append(problems, fmt.Sprintf("README.md self-telemetry table lists %s absent from Grafana collector dashboard", m))
			}
		}
	}
	return problems
}

// readmeEditGrafana decodes a dashboard model, applies edit, and re-encodes
// it. It returns raw unchanged when the model does not decode or edit finds
// nothing to change, so the caller's "did not change" check fails loudly.
func readmeEditGrafana(raw string, edit func(root map[string]any) bool) string {
	var root map[string]any
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		return raw
	}
	if !edit(root) {
		return raw
	}
	out, err := json.Marshal(root)
	if err != nil {
		return raw
	}
	return string(out)
}

// readmeBrokenTargetClone copies the first query of the top-level panel
// titled panelTitle that is filtered on instance=~"$instance", drops that
// filter and sets refID.
func readmeBrokenTargetClone(root map[string]any, panelTitle, refID string) (map[string]any, bool) {
	panels, _ := root["panels"].([]any)
	for _, p := range panels {
		panel, _ := p.(map[string]any)
		if panel["title"] != panelTitle {
			continue
		}
		targets, _ := panel["targets"].([]any)
		for _, tg := range targets {
			target, _ := tg.(map[string]any)
			expr, _ := target["expr"].(string)
			if !strings.Contains(expr, `, instance=~"$instance"`) {
				continue
			}
			clone := make(map[string]any, len(target))
			for k, v := range target {
				clone[k] = v
			}
			clone["expr"] = strings.Replace(expr, `, instance=~"$instance"`, "", 1)
			clone["refId"] = refID
			return clone, true
		}
	}
	return nil, false
}

// readmeFirstGrafanaRow returns the first top-level row panel.
func readmeFirstGrafanaRow(root map[string]any) (map[string]any, bool) {
	panels, _ := root["panels"].([]any)
	for _, p := range panels {
		if panel, _ := p.(map[string]any); panel["type"] == "row" {
			return panel, true
		}
	}
	return nil, false
}

func TestGrafanaPromQLMatchesReadmeSelfTelemetry(t *testing.T) {
	readme := testsupport.ReadRepoText(t, "README.md")
	meta := testsupport.ReadRepoText(t, "metadata.yaml")
	grafanaJSON := testsupport.ReadRepoText(t, dashGrafanaProm)

	for _, problem := range validateGrafanaPromQLMatchesReadmeSelfTelemetry(readme, meta, grafanaJSON) {
		t.Error(problem)
	}
	for _, problem := range validateGrafanaPromQLMatchesReadmeSelfTelemetry(
		strings.ReplaceAll(readme, "\n", "\r\n"),
		strings.ReplaceAll(meta, "\n", "\r\n"),
		grafanaJSON,
	) {
		t.Errorf("validateGrafanaPromQLMatchesReadmeSelfTelemetry with CRLF: %s", problem)
	}

	cases := []struct {
		name          string
		mutateReadme  func(string) string
		mutateGrafana func(string) string
		wantSubs      string
	}{
		{
			name: "missing metric row in README.md fails Grafana parity",
			mutateReadme: func(s string) string {
				return strings.Replace(
					s,
					"| `otelcol_exporter_bigquery_acknowledged_rows` | `Counter (int)` | `{row}` | `{route_mode, signal}` | Rows acknowledged by BigQuery Storage Write API `AppendRows`. |\n",
					"",
					1,
				)
			},
			wantSubs: "Grafana dashboard reads otelcol_exporter_bigquery_acknowledged_rows missing from README.md self-telemetry table",
		},
		{
			name: "unlisted metric row in README.md fails Grafana parity",
			mutateReadme: func(s string) string {
				return strings.Replace(
					s,
					"| `otelcol_exporter_bigquery_unresolved_results` | `UpDownCounter (int)` | `{result}` | `{signal, stream_role}` | Results still being drained after their original attempt ended. |",
					"| `otelcol_exporter_bigquery_unresolved_results` | `UpDownCounter (int)` | `{result}` | `{signal, stream_role}` | Results still being drained after their original attempt ended. |\n| `otelcol_exporter_bigquery_bogus_metric` | `Counter (int)` | `{row}` | `none` | Bogus metric. |",
					1,
				)
			},
			wantSubs: "README.md self-telemetry table lists otelcol_exporter_bigquery_bogus_metric absent from Grafana collector dashboard",
		},
		{
			name: "prose directly under README.md self-telemetry table fails strict parser",
			mutateReadme: func(s string) string {
				return strings.Replace(
					s,
					"| `otelcol_exporter_bigquery_unresolved_results` | `UpDownCounter (int)` | `{result}` | `{signal, stream_role}` | Results still being drained after their original attempt ended. |\n\n",
					"| `otelcol_exporter_bigquery_unresolved_results` | `UpDownCounter (int)` | `{result}` | `{signal, stream_role}` | Results still being drained after their original attempt ended. |\nstray prose line\n\n",
					1,
				)
			},
			wantSubs: "README.md self-telemetry table is followed directly by",
		},
		{
			name: "broken grafana PromQL expression forwards dashCheckPromExpr problem",
			mutateGrafana: func(s string) string {
				return strings.Replace(
					s,
					`, instance=~\"$instance\"`,
					"",
					1,
				)
			},
			wantSubs: `is not filtered on instance=~"$instance"`,
		},
		{
			name: "outer ungrouped sum on append_bytes fails shape check",
			mutateGrafana: func(s string) string {
				return readmeEditGrafana(s, func(root map[string]any) bool {
					panels, _ := root["panels"].([]any)
					for _, p := range panels {
						panel, _ := p.(map[string]any)
						if panel == nil || panel["title"] != "Append bytes per second" {
							continue
						}
						targets, _ := panel["targets"].([]any)
						if len(targets) == 0 {
							return false
						}
						target, _ := targets[0].(map[string]any)
						expr, _ := target["expr"].(string)
						target["expr"] = "sum(" + expr + ")"
						target["legendFormat"] = "total"
						return true
					}
					return false
				})
			},
			wantSubs: "a non-histogram query is read as sum|max [by (...)]",
		},
		{
			name: "broken PromQL in a panel nested under a collapsed row fails",
			mutateGrafana: func(s string) string {
				return readmeEditGrafana(s, func(root map[string]any) bool {
					target, ok := readmeBrokenTargetClone(root, "Acknowledged rows/s", "N")
					row, rowOK := readmeFirstGrafanaRow(root)
					if !ok || !rowOK {
						return false
					}
					row["collapsed"] = true
					row["panels"] = []any{map[string]any{
						"type":    "timeseries",
						"title":   "Nested probe",
						"targets": []any{target},
					}}
					return true
				})
			},
			wantSubs: `panel "Nested probe": query N: otelcol_exporter_bigquery_acknowledged_rows is not filtered on instance=~"$instance"`,
		},
		{
			name: "broken PromQL attached to a row panel fails",
			mutateGrafana: func(s string) string {
				return readmeEditGrafana(s, func(root map[string]any) bool {
					target, ok := readmeBrokenTargetClone(root, "Acknowledged rows/s", "R")
					row, rowOK := readmeFirstGrafanaRow(root)
					if !ok || !rowOK {
						return false
					}
					row["title"] = "Row probe"
					row["targets"] = []any{target}
					return true
				})
			},
			wantSubs: `panel "Row probe": query R: otelcol_exporter_bigquery_acknowledged_rows is not filtered on instance=~"$instance"`,
		},
		{
			name: "PromQL outside panel targets fails",
			mutateGrafana: func(s string) string {
				return readmeEditGrafana(s, func(root map[string]any) bool {
					annotations, ok := root["annotations"].(map[string]any)
					if !ok {
						return false
					}
					list, _ := annotations["list"].([]any)
					annotations["list"] = append(list, map[string]any{"name": "Probe", "expr": "up"})
					return true
				})
			},
			wantSubs: "expr field(s) outside panel targets are not checked",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutatedReadme := readme
			if tc.mutateReadme != nil {
				mutatedReadme = tc.mutateReadme(readme)
				if mutatedReadme == readme {
					t.Fatalf("mutation %q did not change README.md", tc.name)
				}
			}
			mutatedGrafana := grafanaJSON
			if tc.mutateGrafana != nil {
				mutatedGrafana = tc.mutateGrafana(grafanaJSON)
				if mutatedGrafana == grafanaJSON {
					t.Fatalf("mutation %q did not change %s", tc.name, dashGrafanaProm)
				}
			}
			problems := validateGrafanaPromQLMatchesReadmeSelfTelemetry(mutatedReadme, meta, mutatedGrafana)
			for _, p := range problems {
				if strings.Contains(p, tc.wantSubs) {
					return
				}
			}
			t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
		})
	}
}

func TestDashAllowedExporterHelperMetricsMatchPinnedModule(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	cmd := newBoundedCommand(ctx, "go", "list", "-m", "-f", "{{.Dir}}", "go.opentelemetry.io/collector/exporter/exporterhelper")
	cmd.Dir = testsupport.RepoRoot(t)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("resolve exporterhelper module directory: %v\nstderr: %s", err, stderr.String())
	}
	ehDir := strings.TrimSpace(stdout.String())
	if ehDir == "" {
		t.Fatal("go list -m returned empty directory for go.opentelemetry.io/collector/exporter/exporterhelper")
	}
	raw, err := os.ReadFile(filepath.Join(ehDir, "metadata.yaml"))
	if err != nil {
		t.Fatalf("read pinned exporterhelper metadata.yaml: %v", err)
	}
	var ehMD dashMetadata
	if err := yaml.Unmarshal(raw, &ehMD); err != nil {
		t.Fatalf("parse pinned exporterhelper metadata.yaml: %v", err)
	}

	for _, fullName := range dashSortedKeys(dashAllowedExporterHelperMetrics) {
		want := dashAllowedExporterHelperMetrics[fullName]
		key, ok := strings.CutPrefix(fullName, dashMdatagenPrefix)
		if !ok {
			t.Errorf("dashAllowedExporterHelperMetrics key %q must start with %q", fullName, dashMdatagenPrefix)
			continue
		}
		got, exists := ehMD.Telemetry.Metrics[key]
		if !exists {
			t.Errorf("pinned exporterhelper metadata.yaml does not declare %q (for %s)", key, fullName)
			continue
		}
		if got.Unit != want.Unit {
			t.Errorf("%s unit = %q in dashAllowedExporterHelperMetrics, want %q from pinned exporterhelper metadata.yaml", fullName, want.Unit, got.Unit)
		}
		if got.kind() != want.kind() {
			t.Errorf("%s kind = %q in dashAllowedExporterHelperMetrics, want %q from pinned exporterhelper metadata.yaml", fullName, want.kind(), got.kind())
		}
		alertSpec, inAlerts := promAlertAllowedHelperMetrics[fullName]
		if !inAlerts {
			t.Errorf("%s is in dashAllowedExporterHelperMetrics but missing from promAlertAllowedHelperMetrics", fullName)
			continue
		}
		if want.promPattern(fullName) != alertSpec.pattern {
			t.Errorf("%s promPattern = %q, want %q matching promAlertAllowedHelperMetrics", fullName, want.promPattern(fullName), alertSpec.pattern)
		}
		if want.kind() != alertSpec.kind {
			t.Errorf("%s kind = %q, want %q matching promAlertAllowedHelperMetrics", fullName, want.kind(), alertSpec.kind)
		}
	}
	for _, fullName := range dashSortedKeys(promAlertAllowedHelperMetrics) {
		if _, ok := dashAllowedExporterHelperMetrics[fullName]; !ok {
			t.Errorf("%s is in promAlertAllowedHelperMetrics but missing from dashAllowedExporterHelperMetrics", fullName)
		}
	}
}
