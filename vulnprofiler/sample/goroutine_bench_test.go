package sample

import (
	"fmt"
	"runtime"
	"runtime/metrics"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parkGoroutines(tb testing.TB, n int) func() {
	tb.Helper()
	ready := make(chan struct{}, n)
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			<-release
		}()
	}
	for i := 0; i < n; i++ {
		<-ready
	}
	return func() {
		close(release)
		wg.Wait()
	}
}

func BenchmarkGoroutineWeights(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprintf("goroutines=%d", n), func(b *testing.B) {
			release := parkGoroutines(b, n)
			defer release()

			var buf []runtime.StackRecord
			_, buf, _ = GoroutineWeights(buf)

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var err error
				_, buf, err = GoroutineWeights(buf)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkGoroutineWeightsWithoutBufferReuse(b *testing.B) {
	release := parkGoroutines(b, 1000)
	defer release()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := GoroutineWeights(nil); err != nil {
			b.Fatal(err)
		}
	}
}

func TestReportStopTheWorldPause(t *testing.T) {
	if testing.Short() {
		t.Skip("measurement, not an assertion")
	}

	const pauseMetric = "/sched/pauses/total/other:seconds"
	sample := []metrics.Sample{{Name: pauseMetric}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindFloat64Histogram {
		t.Skipf("%s unavailable on this toolchain", pauseMetric)
	}

	for _, n := range []int{100, 1000, 10000} {
		release := parkGoroutines(t, n)

		before := histogramTotals(pauseMetric)
		var buf []runtime.StackRecord
		const snapshots = 20
		for i := 0; i < snapshots; i++ {
			var err error
			_, buf, err = GoroutineWeights(buf)
			if err != nil {
				release()
				t.Fatal(err)
			}
		}
		after := histogramTotals(pauseMetric)
		release()

		count := after.count - before.count
		if count == 0 {
			t.Logf("goroutines=%-6d no stop-the-world pauses recorded", n)
			continue
		}
		t.Logf("goroutines=%-6d %d snapshots -> %d pauses, %.3f ms total, %.3f ms mean",
			n, snapshots, count, after.sum*1e3-before.sum*1e3,
			(after.sum-before.sum)*1e3/float64(count))
	}
}

type histTotals struct {
	count uint64
	sum   float64
}

func histogramTotals(name string) histTotals {
	sample := []metrics.Sample{{Name: name}}
	metrics.Read(sample)
	h := sample[0].Value.Float64Histogram()

	var out histTotals
	for i, c := range h.Counts {
		if c == 0 {
			continue
		}
		out.count += c
		lo := h.Buckets[i]
		if lo < 0 || lo != lo {
			lo = 0
		}
		out.sum += float64(c) * lo
	}
	return out
}

func TestReportStackDepths(t *testing.T) {
	if testing.Short() {
		t.Skip("measurement, not an assertion")
	}

	release := parkGoroutines(t, 200)
	defer release()

	buf := make([]runtime.StackRecord, 0)
	records, _, err := goroutineProfile(buf)
	if err != nil {
		t.Fatal(err)
	}

	var atCap, total int
	deepest := 0
	for i := range records {
		d := len(records[i].Stack())
		total++
		if d > deepest {
			deepest = d
		}
		if d >= 32 {
			atCap++
		}
	}
	t.Logf("goroutines=%d deepest=%d at-or-over-32-frames=%d (%.1f%% possibly truncated)",
		total, deepest, atCap, 100*float64(atCap)/float64(total))
}

func TestStopTheWorldStaysWithinBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("timing-sensitive")
	}

	const (
		goroutines        = 10000
		snapshots         = 20
		budgetPerSnapshot = 500 * time.Microsecond
	)

	const pauseMetric = "/sched/pauses/total/other:seconds"
	sample := []metrics.Sample{{Name: pauseMetric}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindFloat64Histogram {
		t.Skipf("%s unavailable on this toolchain", pauseMetric)
	}

	release := parkGoroutines(t, goroutines)
	defer release()

	before := histogramTotals(pauseMetric)
	var buf []runtime.StackRecord
	for i := 0; i < snapshots; i++ {
		var err error
		_, buf, err = GoroutineWeights(buf)
		require.NoError(t, err)
	}
	after := histogramTotals(pauseMetric)

	perSnapshot := time.Duration((after.sum - before.sum) / snapshots * float64(time.Second))
	t.Logf("%d goroutines: %v stop-the-world per snapshot (budget %v)",
		goroutines, perSnapshot, budgetPerSnapshot)

	assert.Less(t, perSnapshot, budgetPerSnapshot)
}
