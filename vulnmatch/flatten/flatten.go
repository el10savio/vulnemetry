package flatten

// A producer's snapshot taken apart into what the cross-reference needs, and put
// back together with what it loses

import "github.com/el10savio/vulnemetry/vulncore"

type CountedHit struct {
	Hit     vulncore.Hit
	Windows uint64
	Samples uint64
}

func Events(snap vulncore.Snapshot) ([]vulncore.ExecEvent, map[string]uint64) {
	events := make([]vulncore.ExecEvent, 0, len(snap.Frames))
	windows := make(map[string]uint64, len(snap.Frames))

	for i := range snap.Frames {
		fc := &snap.Frames[i]
		events = append(events, vulncore.ExecEvent{
			Timestamp: fc.LastSeen,
			Service:   snap.Service,
			Symbol:    fc.Symbol,
			Package:   fc.Package,
			Module:    fc.Module,
			Version:   fc.Version,
			Samples:   uint32(fc.Samples),
			WindowMs:  snap.WindowMs,
			GOOS:      snap.GOOS,
			GOARCH:    snap.GOARCH,
			Observer:  fc.Observer,
		})
		windows[windowKey(fc.Symbol, fc.Module, fc.Version, fc.Observer)] = fc.Windows
	}

	return events, windows
}

func Count(hits []vulncore.Hit, windows map[string]uint64) []CountedHit {
	out := make([]CountedHit, 0, len(hits))
	for i := range hits {
		h := hits[i]
		out = append(out, CountedHit{
			Hit:     h,
			Windows: windows[windowKey(h.Symbol, h.Module, h.Version, h.Observer)],
			Samples: uint64(h.Samples),
		})
	}

	return out
}

func windowKey(symbol, module, version, observer string) string {
	return symbol + "\x00" + module + "\x00" + version + "\x00" + observer
}
