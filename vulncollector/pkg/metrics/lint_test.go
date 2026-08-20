package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

func TestSeriesPassPrometheusLint(t *testing.T) {
	r := New()

	r.SetFleet("checkout", "i-checkout", boot, []FleetRow{
		row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 7, 42),
	})
	r.ObserveRead(10)
	r.ObserveReadFailure("cart:8080", ReasonUnreachable)
	r.ObserveIndex(1234, "rev-1", eventStamp)
	r.ObserveExport("cart:8080", eventStamp)

	problems, err := testutil.CollectAndLint(r)
	require.NoError(t, err)

	for _, problem := range problems {
		t.Errorf("%s: %s", problem.Metric, problem.Text)
	}
}
