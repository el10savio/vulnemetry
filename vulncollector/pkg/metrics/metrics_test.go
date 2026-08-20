package metrics

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

var eventStamp = time.Date(2026, 8, 15, 12, 0, 0, 0, time.UTC)

const boot = "boot-1"

func row(osv, symbol, observer string, windows, samples uint64) FleetRow {
	return FleetRow{
		OSVID:     osv,
		Symbol:    symbol,
		Package:   "golang.org/x/text/language",
		Module:    "golang.org/x/text",
		Version:   "0.3.6",
		Severity:  "HIGH",
		MatchKind: vulncore.MatchSymbol,
		Observer:  observer,
		Windows:   windows,
		Samples:   samples,
	}
}

func gather(t *testing.T, r *Registry) map[string][]*dto.Metric {
	t.Helper()

	reg := prometheus.NewPedanticRegistry()
	require.NoError(t, reg.Register(r))

	mfs, err := reg.Gather()
	require.NoError(t, err)

	out := make(map[string][]*dto.Metric, len(mfs))
	for _, mf := range mfs {
		out[mf.GetName()] = mf.GetMetric()
	}
	return out
}

func labelsOf(m *dto.Metric) map[string]string {
	out := make(map[string]string, len(m.GetLabel()))
	for _, lp := range m.GetLabel() {
		out[lp.GetName()] = lp.GetValue()
	}
	return out
}

func TestSettingIsIdempotent(t *testing.T) {
	type want struct {
		series  int
		windows float64
		samples float64
	}

	r := New()
	rows := []FleetRow{row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 7, 42)}

	r.SetFleet("checkout", "i-checkout", boot, rows)
	r.SetFleet("checkout", "i-checkout", boot, rows)
	r.SetFleet("checkout", "i-checkout", boot, rows)

	got := gather(t, r)
	require.Len(t, got["vulnexec_hits_total"], 1)

	assert.Equal(t, want{series: 1, windows: 7, samples: 42}, want{
		series:  len(got["vulnexec_hits_total"]),
		windows: got["vulnexec_hits_total"][0].GetCounter().GetValue(),
		samples: got["vulnexec_samples_total"][0].GetCounter().GetValue(),
	})
}

func TestCountersFollowTheProducer(t *testing.T) {
	r := New()

	r.SetFleet("checkout", "i-checkout", boot, []FleetRow{row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 3, 10)})
	r.SetFleet("checkout", "i-checkout", boot, []FleetRow{row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 9, 55)})

	got := gather(t, r)
	assert.Equal(t, float64(9), got["vulnexec_hits_total"][0].GetCounter().GetValue())
	assert.Equal(t, float64(55), got["vulnexec_samples_total"][0].GetCounter().GetValue())
}

func TestRestartedProducerReplacesItsSeries(t *testing.T) {
	type want struct {
		series  int
		windows float64
	}

	r := New()
	r.SetFleet("checkout", "i-checkout", "boot-old", []FleetRow{
		row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 500, 9000),
		row("GO-2022-1059", "language.MatchStrings", vulncore.ObserverCPU, 400, 8000),
	})

	r.SetFleet("checkout", "i-checkout", "boot-new", []FleetRow{
		row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 2, 11),
	})

	got := gather(t, r)
	assert.Equal(t, want{series: 1, windows: 2}, want{
		series:  len(got["vulnexec_hits_total"]),
		windows: got["vulnexec_hits_total"][0].GetCounter().GetValue(),
	})
}

func TestReplicasOfOneServiceDoNotEvictEachOther(t *testing.T) {
	type want struct {
		series   int
		replicas []string
	}

	r := New()
	r.SetFleet("checkout", "pod-a", "boot-a", []FleetRow{
		row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 5, 50),
	})
	r.SetFleet("checkout", "pod-b", "boot-b", []FleetRow{
		row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 7, 70),
	})
	r.SetFleet("checkout", "pod-a", "boot-a", []FleetRow{
		row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 6, 60),
	})

	got := gather(t, r)
	var replicas []string
	for _, m := range got["vulnexec_hits_total"] {
		for _, l := range m.GetLabel() {
			if l.GetName() == "replica" {
				replicas = append(replicas, l.GetValue())
			}
		}
	}
	sort.Strings(replicas)

	assert.Equal(t, want{series: 2, replicas: []string{"pod-a", "pod-b"}}, want{
		series:   len(got["vulnexec_hits_total"]),
		replicas: replicas,
	})
}

func TestEvictsSeriesNobodyRefreshes(t *testing.T) {
	clk := &fakeClock{t: eventStamp}
	r := New(WithTTL(time.Minute), withClock(clk.now))

	r.SetFleet("checkout", "i-checkout", boot, []FleetRow{row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 1, 5)})

	got := gather(t, r)
	require.Len(t, got["vulnexec_hits_total"], 1)

	clk.advance(30 * time.Second)
	got = gather(t, r)
	assert.Len(t, got["vulnexec_hits_total"], 1)

	clk.advance(2 * time.Minute)
	got = gather(t, r)
	assert.Empty(t, got["vulnexec_hits_total"])
	assert.Equal(t, float64(1), got["vulnexec_series_evicted_total"][0].GetCounter().GetValue())
}

func TestRefreshingKeepsSeriesAlive(t *testing.T) {
	clk := &fakeClock{t: eventStamp}
	r := New(WithTTL(time.Minute), withClock(clk.now))

	for i := 1; i <= 8; i++ {
		r.SetFleet("cart", "i-cart", boot, []FleetRow{
			row("GO-2020-0036", "yaml.Unmarshal", vulncore.ObserverCPU, uint64(i), uint64(i*2)),
		})
		clk.advance(30 * time.Second)
		gather(t, r)
	}

	got := gather(t, r)
	require.Len(t, got["vulnexec_hits_total"], 1)
	assert.Equal(t, float64(8), got["vulnexec_hits_total"][0].GetCounter().GetValue())
	assert.Equal(t, float64(0), got["vulnexec_series_evicted_total"][0].GetCounter().GetValue())
}

func TestLabelsExcludeUnboundedKeys(t *testing.T) {
	r := New()
	r.SetFleet("checkout", "i-checkout", boot, []FleetRow{row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 1, 1)})

	got := gather(t, r)
	require.Len(t, got["vulnexec_hits_total"], 1)

	names := labelsOf(got["vulnexec_hits_total"][0])
	for _, banned := range []string{"file", "line"} {
		_, present := names[banned]
		assert.False(t, present)
	}
	for _, v := range names {
		assert.False(t, strings.Contains(v, "/go/pkg/mod/"))
	}
}

func TestObserverKeepsIncomparableWeightsApart(t *testing.T) {
	r := New()

	r.SetFleet("checkout", "i-checkout", boot, []FleetRow{
		row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 1, 10),
		row("GO-2021-0113", "language.Parse", vulncore.ObserverGoroutine, 1, 400),
	})

	got := gather(t, r)
	require.Len(t, got["vulnexec_samples_total"], 2)

	byObserver := map[string]float64{}
	for _, m := range got["vulnexec_samples_total"] {
		byObserver[labelsOf(m)["observer"]] = m.GetCounter().GetValue()
	}
	assert.Equal(t, map[string]float64{
		vulncore.ObserverCPU:       10,
		vulncore.ObserverGoroutine: 400,
	}, byObserver)
}

func TestRefusesNewSeriesBeyondCeiling(t *testing.T) {
	r := New(WithMaxSeries(2), WithTTL(time.Hour))

	r.SetFleet("a", "i-a", boot, []FleetRow{
		row("GO-1", "s1", vulncore.ObserverCPU, 1, 1),
		row("GO-2", "s2", vulncore.ObserverCPU, 1, 1),
		row("GO-3", "s3", vulncore.ObserverCPU, 1, 1),
	})

	got := gather(t, r)
	assert.Len(t, got["vulnexec_hits_total"], 2)
	assert.Equal(t, float64(1), got["vulnexec_series_rejected_total"][0].GetCounter().GetValue())
}

func TestCountsReadsAndFailuresApart(t *testing.T) {
	r := New()
	r.ObserveRead(10)
	r.ObserveRead(5)
	r.ObserveReadFailure("cart:8080", ReasonUnreachable)
	r.ObserveReadFailure("cart:8080", ReasonUnreachable)

	got := gather(t, r)
	assert.Equal(t, float64(15), got["vulnexec_frames_read_total"][0].GetCounter().GetValue())

	byReason := map[string]float64{}
	for _, m := range got["vulnexec_target_read_failures_total"] {
		byReason[labelsOf(m)["reason"]] = m.GetCounter().GetValue()
	}
	assert.Equal(t, map[string]float64{ReasonUnreachable: 2}, byReason)
}

func TestIndexRevisionIsQueryable(t *testing.T) {
	r := New()
	r.ObserveIndex(4134, "2026-08-15T06:00:00Z", eventStamp)

	got := gather(t, r)
	require.Len(t, got["vulnexec_vulndb_entries"], 1)
	assert.Equal(t, float64(4134), got["vulnexec_vulndb_entries"][0].GetGauge().GetValue())
	assert.Equal(t, "2026-08-15T06:00:00Z", labelsOf(got["vulnexec_vulndb_entries"][0])["revision"])
}

func TestAZeroMaxSeriesKeepsTheDefaultRatherThanRejectingEverything(t *testing.T) {
	r := New(WithMaxSeries(0))

	r.SetFleet("checkout", "i-checkout", boot,
		[]FleetRow{row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 7, 42)})

	assert.Len(t, gather(t, r)["vulnexec_hits_total"], 1)
}

func TestAZeroTTLKeepsTheDefaultRatherThanExpiringEverything(t *testing.T) {
	clock := &fakeClock{t: eventStamp}
	r := New(WithTTL(0), withClock(clock.now))

	r.SetFleet("checkout", "i-checkout", boot,
		[]FleetRow{row("GO-2021-0113", "language.Parse", vulncore.ObserverCPU, 7, 42)})

	clock.advance(time.Second)

	assert.Len(t, gather(t, r)["vulnexec_hits_total"], 1)
}

func TestAProducerStopsBeingCountedOnceNothingExportsForTheTTL(t *testing.T) {
	clock := &fakeClock{t: eventStamp}
	r := New(WithTTL(time.Minute), withClock(clock.now))

	require.True(t, r.ObserveExport("checkout:8080", eventStamp))
	require.True(t, r.ObserveExport("cart:8080", eventStamp))

	assert.Equal(t, 2.0, gaugeValue(t, r, "vulnexec_producers_reporting"))

	clock.advance(2 * time.Minute)

	assert.Zero(t, gaugeValue(t, r, "vulnexec_producers_reporting"))
}

func TestAnExportStampOnlyEverMovesForward(t *testing.T) {
	clock := &fakeClock{t: eventStamp}
	r := New(withClock(clock.now))

	newer := eventStamp
	older := eventStamp.Add(-time.Minute)

	require.True(t, r.ObserveExport("checkout:8080", newer))

	assert.False(t, r.ObserveExport("checkout:8080", older))
	assert.False(t, r.ObserveExport("checkout:8080", newer))
	assert.True(t, r.ObserveExport("checkout:8080", newer.Add(time.Second)))
}

func TestAProducerWithNoStampIsAcceptedWithoutDisarmingTheGuard(t *testing.T) {
	clock := &fakeClock{t: eventStamp}
	r := New(withClock(clock.now))

	assert.True(t, r.ObserveExport("checkout:8080", time.Time{}))

	require.True(t, r.ObserveExport("checkout:8080", eventStamp))
	assert.False(t, r.ObserveExport("checkout:8080", eventStamp.Add(-time.Minute)))
}

func TestTheLastExportStampIsThisCollectorsClockAndNotTheSenders(t *testing.T) {
	clock := &fakeClock{t: eventStamp}
	r := New(withClock(clock.now))

	require.True(t, r.ObserveExport("checkout:8080", eventStamp.Add(72*time.Hour)))

	assert.InDelta(t, float64(eventStamp.UnixNano())/1e9,
		gaugeValue(t, r, "vulnexec_last_export_timestamp_seconds"), 0.001)
}

func gaugeValue(t *testing.T, r *Registry, name string) float64 {
	t.Helper()

	ms := gather(t, r)[name]
	require.Len(t, ms, 1)

	return ms[0].GetGauge().GetValue()
}

func TestAProducerThatStopsFailingStopsBeingCounted(t *testing.T) {
	clock := &fakeClock{t: eventStamp}
	r := New(WithTTL(time.Minute), withClock(clock.now))

	r.ObserveReadFailure("cart:8080", ReasonUnreachable)
	r.ObserveReadFailure("checkout:8080", ReasonUnmatched)

	require.Len(t, gather(t, r)["vulnexec_target_read_failures_total"], 2)

	clock.advance(2 * time.Minute)

	assert.Empty(t, gather(t, r)["vulnexec_target_read_failures_total"])
}

func TestAFailureNamesTheProducerAndTheFault(t *testing.T) {
	r := New()

	r.ObserveReadFailure("cart:8080", ReasonUnreachable)

	ms := gather(t, r)["vulnexec_target_read_failures_total"]
	require.Len(t, ms, 1)

	got := labelsOf(ms[0])
	assert.Equal(t, "cart:8080", got["target"])
	assert.Equal(t, ReasonUnreachable, got["reason"])
}

func TestAnUnreadableIndexIsASeriesAndNotJustFrozenGauges(t *testing.T) {
	r := New()

	r.ObserveIndex(4134, "rev-1", eventStamp)
	require.Equal(t, 1.0, gaugeValue(t, r, "vulnexec_vulndb_readable"))

	before := gaugeValue(t, r, "vulnexec_vulndb_entries")
	r.ObserveIndexUnreadable()

	assert.Zero(t, gaugeValue(t, r, "vulnexec_vulndb_readable"))
	assert.Equal(t, before, gaugeValue(t, r, "vulnexec_vulndb_entries"))

	r.ObserveIndex(4134, "rev-1", eventStamp)
	assert.Equal(t, 1.0, gaugeValue(t, r, "vulnexec_vulndb_readable"))
}
