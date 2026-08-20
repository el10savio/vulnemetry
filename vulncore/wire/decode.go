package wire

func WindowSeconds(windowMs uint32) float64 { return float64(windowMs) / 1000 }

func WindowMillis(seconds float64) uint32 { return uint32(seconds * 1000) }

type Labels interface {
	Get(name string) string
}

type SnapshotBuilder struct {
	snap   Snapshot
	frames map[frameKey]*frameCount
}

type frameKey struct{ symbol, pkg, module, version, observer string }

type frameCount struct{ windows, samples uint64 }

func NewSnapshotBuilder() *SnapshotBuilder {
	return &SnapshotBuilder{frames: map[frameKey]*frameCount{}}
}

func (b *SnapshotBuilder) Sample(name string, l Labels, v float64) {
	switch name {
	case MetricProducerInfo:
		b.snap.Service = l.Get(LabelService)
		b.snap.Replica = l.Get(LabelReplica)
		b.snap.BootID = l.Get(LabelBootID)
		b.snap.GOOS = l.Get(LabelGOOS)
		b.snap.GOARCH = l.Get(LabelGOARCH)
		b.snap.CPUAvailable = l.Get(LabelCPUProfiling) == "true"
	case MetricWindowSeconds:
		b.snap.WindowMs = WindowMillis(v)
	case MetricFrameWindows:
		b.frame(l).windows = uint64(v)
	case MetricFrameSamples:
		b.frame(l).samples = uint64(v)
	}
}

func (b *SnapshotBuilder) frame(l Labels) *frameCount {
	k := frameKey{
		symbol:   l.Get(LabelSymbol),
		pkg:      l.Get(LabelPackage),
		module:   l.Get(LabelModule),
		version:  l.Get(LabelVersion),
		observer: l.Get(LabelObserver),
	}

	fc, ok := b.frames[k]
	if !ok {
		fc = &frameCount{}
		b.frames[k] = fc
	}

	return fc
}

func (b *SnapshotBuilder) Identified() bool { return b.snap.BootID != "" }

func (b *SnapshotBuilder) Snapshot() Snapshot {
	snap := b.snap

	snap.Frames = make([]FrameCount, 0, len(b.frames))
	for k, fc := range b.frames {
		snap.Frames = append(snap.Frames, FrameCount{
			Symbol: k.symbol, Package: k.pkg, Module: k.module,
			Version: k.version, Observer: k.observer,
			Windows: fc.windows, Samples: fc.samples,
		})
	}

	return snap
}
