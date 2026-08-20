package metrics

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

const goldenSurface = `vulnexec_frames_read_total{}
vulnexec_hits_total{match_kind,module,observer,osv_id,package,replica,service,severity,symbol,version}
vulnexec_last_export_timestamp_seconds{}
vulnexec_producers_reporting{}
vulnexec_samples_total{match_kind,module,observer,osv_id,package,replica,service,severity,symbol,version}
vulnexec_series_evicted_total{}
vulnexec_series_live{}
vulnexec_series_rejected_total{}
vulnexec_target_read_failures_total{reason,target}
vulnexec_vulndb_entries{revision}
vulnexec_vulndb_readable{}
vulnexec_vulndb_refresh_timestamp_seconds{}`

func TestExpositionSurfaceIsStable(t *testing.T) {
	r := New()

	r.SetFleet("checkout", "i-checkout", boot, []FleetRow{
		row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 1, 1),
	})
	r.ObserveRead(1)
	r.ObserveReadFailure("cart:8080", ReasonUnreachable)
	r.ObserveIndex(4134, "2026-08-15T06:00:00Z", eventStamp)

	reg := prometheus.NewPedanticRegistry()
	require.NoError(t, reg.Register(r))

	mfs, err := reg.Gather()
	require.NoError(t, err)

	lines := make([]string, 0, len(mfs))
	for _, mf := range mfs {
		var labels []string
		if len(mf.GetMetric()) > 0 {
			for _, lp := range mf.GetMetric()[0].GetLabel() {
				labels = append(labels, lp.GetName())
			}
		}
		sort.Strings(labels)
		lines = append(lines, fmt.Sprintf("%s{%s}", mf.GetName(), strings.Join(labels, ",")))
	}
	sort.Strings(lines)

	assert.Equal(t, goldenSurface, strings.Join(lines, "\n"))
}
