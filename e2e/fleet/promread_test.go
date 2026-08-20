package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeProm struct {
	series []map[string]string
	values map[string]float64
	asked  []string
}

func (f *fakeProm) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		expr := r.Form.Get("query")
		f.asked = append(f.asked, expr)

		metric := expr
		for _, name := range []string{"vulnexec_hits_total", "vulnexec_samples_total",
			"vulnexec_hits_total", "vulnexec_frames_read_total"} {
			if strings.Contains(expr, name) {
				metric = name
				break
			}
		}

		collapsing := strings.HasPrefix(expr, "max by (")

		seen := map[string]bool{}
		var result []map[string]any
		for _, lbls := range f.series {
			key := lbls["service"] + lbls["osv_id"] + lbls["symbol"] + lbls["observer"]
			out := map[string]string{}
			for k, v := range lbls {
				if collapsing && k == "instance" {
					continue
				}
				out[k] = v
			}
			if collapsing {
				if seen[key] {
					continue
				}
				seen[key] = true
			}
			result = append(result, map[string]any{
				"metric": out,
				"value":  []any{1786800000.0, formatFloat(f.values[metric])},
			})
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data":   map[string]any{"resultType": "vector", "result": result},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func formatFloat(v float64) string {
	b, _ := json.Marshal(v)
	return strings.Trim(string(b), `"`)
}

func duplicatedSeries() []map[string]string {
	base := map[string]string{
		"service": "checkout-a1", "osv_id": "GO-2021-0113",
		"symbol": "golang.org/x/text/language.Parse", "package": "golang.org/x/text/language",
		"module": "golang.org/x/text", "version": "0.3.6",
		"severity": "HIGH", "match_kind": "symbol", "observer": "cpu",
	}
	a, b := map[string]string{}, map[string]string{}
	for k, v := range base {
		a[k], b[k] = v, v
	}
	a["instance"] = "172.18.0.7:9090"
	b["instance"] = "172.18.0.9:9090"
	return []map[string]string{a, b}
}

func TestTwoCollectorsReportingOneFindingIsOneRow(t *testing.T) {
	type want struct {
		rows    int
		samples uint32
	}

	prom := &fakeProm{
		series: duplicatedSeries(),
		values: map[string]float64{
			"vulnexec_hits_total":    7,
			"vulnexec_samples_total": 42,
		},
	}
	srv := prom.serve(t)

	reader, err := newPromRowReader(srv.URL)
	require.NoError(t, err)

	rows, err := reader.Rows(t.Context())
	require.NoError(t, err)

	assert.Equal(t, want{rows: 1, samples: 42}, want{
		rows:    len(rows),
		samples: rows[0].Samples,
	})
}

func TestFleetQueriesCollapseAcrossCollectors(t *testing.T) {
	prom := &fakeProm{
		series: duplicatedSeries(),
		values: map[string]float64{"vulnexec_hits_total": 1, "vulnexec_samples_total": 1},
	}
	srv := prom.serve(t)
	r, err := newPromRowReader(srv.URL)
	require.NoError(t, err)

	_, err = r.Rows(t.Context())
	require.NoError(t, err)
	_, err = r.Count(t.Context())
	require.NoError(t, err)

	require.NotEmpty(t, prom.asked)
	for _, expr := range prom.asked {
		assert.True(t, strings.HasPrefix(expr, "max by ("))
		assert.NotContains(t, expr, "sum by (")
	}
}
