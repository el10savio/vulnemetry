package flatten

// Flattening is the step between a producer's snapshot and the cross-reference: every
// frame must become an event carrying the process context the matcher needs, and every
// window count must survive alongside it

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

func TestSnapshotFlattensIntoMatchableEvents(t *testing.T) {
	snap := vulncore.Snapshot{
		Service: "checkout", Replica: "pod-a", BootID: "boot-1",
		GOOS: "linux", GOARCH: "amd64", WindowMs: 10000,
		Frames: []vulncore.FrameCount{
			{
				Symbol: "golang.org/x/text/language.Parse", Package: "golang.org/x/text/language",
				Module: "golang.org/x/text", Version: "v0.3.6", Observer: vulncore.ObserverCPU,
				Windows: 3, Samples: 42, LastSeen: time.Now(),
			},
			{
				Symbol: "golang.org/x/text/language.Parse", Package: "golang.org/x/text/language",
				Module: "golang.org/x/text", Version: "v0.3.6", Observer: vulncore.ObserverGoroutine,
				Windows: 1, Samples: 7, LastSeen: time.Now(),
			},
		},
	}

	events, windows := Events(snap)
	require.Len(t, events, len(snap.Frames))

	byKey := make(map[string]vulncore.ExecEvent, len(events))
	for _, ev := range events {
		byKey[ev.Symbol+"\x00"+ev.Observer] = ev
	}

	for _, fc := range snap.Frames {
		ev, ok := byKey[fc.Symbol+"\x00"+fc.Observer]
		require.True(t, ok)

		assert.Equal(t, fc.Package, ev.Package)
		assert.Equal(t, fc.Module, ev.Module)
		assert.Equal(t, fc.Version, ev.Version)
		assert.Equal(t, fc.Observer, ev.Observer)
		assert.Equal(t, uint32(fc.Samples), ev.Samples)

		assert.Equal(t, snap.Service, ev.Service)
		assert.Equal(t, snap.GOOS, ev.GOOS)
		assert.Equal(t, snap.WindowMs, ev.WindowMs)
	}

	assert.Len(t, windows, len(snap.Frames))
}

func TestWindowCountsAreKeptPerObserver(t *testing.T) {
	hits := []vulncore.Hit{
		{Symbol: "pkg.F", Module: "m", Version: "v1", Observer: vulncore.ObserverCPU, Samples: 42},
		{Symbol: "pkg.F", Module: "m", Version: "v1", Observer: vulncore.ObserverGoroutine, Samples: 7},
	}
	windows := map[string]uint64{
		windowKey("pkg.F", "m", "v1", vulncore.ObserverCPU):       3,
		windowKey("pkg.F", "m", "v1", vulncore.ObserverGoroutine): 1,
	}

	counted := Count(hits, windows)
	require.Len(t, counted, len(hits))

	got := map[string]uint64{}
	for _, ch := range counted {
		got[ch.Hit.Observer] = ch.Windows
	}

	assert.Equal(t, uint64(3), got[vulncore.ObserverCPU])
	assert.Equal(t, uint64(1), got[vulncore.ObserverGoroutine])
}
