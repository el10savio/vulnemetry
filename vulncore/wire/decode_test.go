package wire

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeLabels map[string]string

func (l fakeLabels) Get(name string) string { return l[name] }

func TestTheWindowSurvivesBothDirections(t *testing.T) {
	assert.InDelta(t, 10.0, WindowSeconds(10000), 0.001)
	assert.Equal(t, uint32(10000), WindowMillis(10))
	assert.Equal(t, uint32(20000), WindowMillis(WindowSeconds(20000)))
}

func TestSamplesRebuildTheProducersSnapshot(t *testing.T) {
	b := NewSnapshotBuilder()

	require.False(t, b.Identified())

	b.Sample(MetricProducerInfo, fakeLabels{
		LabelService: "checkout", LabelReplica: "pod-a", LabelBootID: "boot-1",
		LabelGOOS: "linux", LabelGOARCH: "amd64", LabelCPUProfiling: "true",
	}, 1)
	b.Sample(MetricWindowSeconds, fakeLabels{}, 10)

	frame := fakeLabels{
		LabelSymbol:  "golang.org/x/text/language.Parse",
		LabelPackage: "golang.org/x/text/language",
		LabelModule:  "golang.org/x/text", LabelVersion: "v0.3.6",
		LabelObserver: ObserverCPU,
	}
	b.Sample(MetricFrameWindows, frame, 3)
	b.Sample(MetricFrameSamples, frame, 42)

	b.Sample("go_goroutines", fakeLabels{}, 91)

	require.True(t, b.Identified())

	snap := b.Snapshot()

	assert.Equal(t, "checkout", snap.Service)
	assert.Equal(t, "pod-a", snap.Replica)
	assert.Equal(t, "boot-1", snap.BootID)
	assert.Equal(t, "linux", snap.GOOS)
	assert.Equal(t, "amd64", snap.GOARCH)
	assert.True(t, snap.CPUAvailable)
	assert.Equal(t, uint32(10000), snap.WindowMs)

	require.Len(t, snap.Frames, 1)
	assert.Equal(t, uint64(3), snap.Frames[0].Windows)
	assert.Equal(t, uint64(42), snap.Frames[0].Samples)
	assert.Equal(t, ObserverCPU, snap.Frames[0].Observer)
}

func TestOneFunctionSeenByBothObserversStaysTwoFrames(t *testing.T) {
	b := NewSnapshotBuilder()
	b.Sample(MetricProducerInfo, fakeLabels{LabelBootID: "boot-1"}, 1)

	for _, observer := range []string{ObserverCPU, ObserverGoroutine} {
		b.Sample(MetricFrameWindows, fakeLabels{
			LabelSymbol: "pkg.F", LabelModule: "m",
			LabelVersion: "v1", LabelObserver: observer,
		}, 1)
	}

	assert.Len(t, b.Snapshot().Frames, 2)
}
