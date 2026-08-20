package lib

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncollector/pkg/metrics"
	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch"
)

func testIngest(t *testing.T) (*Ingest, *captureMatcher, *metrics.Registry) {
	t.Helper()

	match := &captureMatcher{}
	fleet := metrics.New()

	return &Ingest{match: match, report: newReporter(fleet)}, match, fleet
}

type captureMatcher struct {
	snap  vulncore.Snapshot
	calls int
	err   error
}

func (m *captureMatcher) ConsumeSnapshot(
	_ context.Context, snap vulncore.Snapshot,
) ([]vulnmatch.CountedHit, error) {
	m.calls++
	m.snap = snap

	return nil, m.err
}

func snapshotOf(windows uint64) vulncore.Snapshot {
	return vulncore.Snapshot{
		Service: "checkout",
		Replica: "pod-a",
		BootID:  "boot-1",
		Frames: []vulncore.FrameCount{{
			Symbol:   "golang.org/x/text/language.Parse",
			Package:  "golang.org/x/text/language",
			Module:   "golang.org/x/text",
			Version:  "v0.3.6",
			Observer: vulncore.ObserverCPU,
			Windows:  windows,
		}},
	}
}

func yes() *bool { v := true; return &v }

func no() *bool { v := false; return &v }

func TestWhichDeliveriesCount(t *testing.T) {
	type args struct {
		up   *bool
		snap vulncore.Snapshot
	}
	type want struct {
		consumed int
		failures int
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a producer that was reached and identified itself is matched",
			args: args{up: yes(), snap: snapshotOf(3)},
			want: want{consumed: 1, failures: 0},
		},
		{
			name: "a scrape that failed is reported rather than silent",
			args: args{up: no(), snap: vulncore.Snapshot{}},
			want: want{consumed: 0, failures: 1},
		},
		{
			name: "a delivery with no up at all is not treated as an unreachable producer",
			args: args{up: nil, snap: snapshotOf(3)},
			want: want{consumed: 1, failures: 0},
		},
		{
			name: "a reachable non-producer is neither matched nor reported",
			args: args{up: yes(), snap: vulncore.Snapshot{}},
			want: want{consumed: 0, failures: 0},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ing, match, fleet := testIngest(t)

			ing.Accept(t.Context(), "checkout:8080", time.Now(), tt.args.up, tt.args.snap)

			assert.Equal(t, tt.want.consumed, match.calls)
			assert.Equal(t, tt.want.failures,
				testutil.CollectAndCount(fleet, "vulnexec_target_read_failures_total"))
		})
	}
}

func TestAnOlderRedeliveryDoesNotWalkTheFleetBackwards(t *testing.T) {
	ing, match, _ := testIngest(t)

	newer := time.Now()
	older := newer.Add(-time.Minute)

	ing.Accept(t.Context(), "checkout:8080", newer, yes(), snapshotOf(9))
	ing.Accept(t.Context(), "checkout:8080", older, yes(), snapshotOf(3))

	assert.Equal(t, 1, match.calls)
	assert.Equal(t, uint64(9), match.snap.Frames[0].Windows)
}

func TestAnIdenticalRedeliveryIsMatchedOnce(t *testing.T) {
	ing, match, _ := testIngest(t)

	at := time.Now()
	snap := snapshotOf(7)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ing.Accept(context.Background(), "checkout:8080", at, yes(), snap)
		}()
	}
	wg.Wait()

	assert.Equal(t, 1, match.calls)
}

func TestEachProducerCarriesItsOwnWatermark(t *testing.T) {
	ing, match, _ := testIngest(t)

	at := time.Now()

	ing.Accept(t.Context(), "checkout:8080", at, yes(), snapshotOf(3))
	ing.Accept(t.Context(), "cart:8080", at.Add(-time.Minute), yes(), snapshotOf(5))

	assert.Equal(t, 2, match.calls)
}

func TestAMatchedSnapshotIsCountedAndPublished(t *testing.T) {
	ing, match, fleet := testIngest(t)

	ing.consume(t.Context(), "checkout:8080", snapshotOf(3))

	require.Equal(t, 1, match.calls)
	assert.Equal(t, "checkout", match.snap.Service)
	assert.Equal(t, 1, testutil.CollectAndCount(fleet, "vulnexec_frames_read_total"))
}

func TestAMatchThatFailedIsSurvivedRatherThanPropagated(t *testing.T) {
	ing, match, fleet := testIngest(t)
	match.err = errors.New("index unreadable")

	ing.consume(t.Context(), "checkout:8080", snapshotOf(3))

	assert.Equal(t, 1, testutil.CollectAndCount(fleet, "vulnexec_target_read_failures_total"))
	assert.Zero(t, testutil.CollectAndCount(fleet, "vulnexec_hits_total"))
}

func failureReasons(t *testing.T, fleet *metrics.Registry) map[string]float64 {
	t.Helper()

	reg := prometheus.NewPedanticRegistry()
	require.NoError(t, reg.Register(fleet))

	mfs, err := reg.Gather()
	require.NoError(t, err)

	out := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "vulnexec_target_read_failures_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "reason" {
					out[lp.GetValue()] = m.GetCounter().GetValue()
				}
			}
		}
	}

	return out
}

func TestALostRoundSaysWhichHalfFailed(t *testing.T) {
	type args struct {
		matchErr error
		up       *bool
	}
	type want struct {
		reason string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a producer that could not be reached is the producer's side of the wire",
			args: args{up: no()},
			want: want{reason: metrics.ReasonUnreachable},
		},
		{
			name: "a producer that was read but could not be matched is this collector's index",
			args: args{up: yes(), matchErr: errors.New("index unreadable")},
			want: want{reason: metrics.ReasonUnmatched},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ing, match, fleet := testIngest(t)
			match.err = tt.args.matchErr

			ing.Accept(t.Context(), "checkout:8080", time.Now(), tt.args.up, snapshotOf(3))

			got := failureReasons(t, fleet)

			assert.Equal(t, float64(1), got[tt.want.reason])
			assert.Len(t, got, 1)
		})
	}
}
