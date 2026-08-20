package detect

//go:generate go tool mockgen -destination=mock_source_test.go -package=detect github.com/el10savio/vulnemetry/vulnmatch/osv Source

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

type Detector struct {
	source atomic.Pointer[sourceHolder]
}

type sourceHolder struct{ src osv.Source }

func New(src osv.Source) *Detector {
	d := &Detector{}
	d.SetSource(src)

	return d
}

func (d *Detector) SetSource(src osv.Source) {
	d.source.Store(&sourceHolder{src: src})
}

func (d *Detector) Source() osv.Source {
	h := d.source.Load()
	if h == nil {
		return nil
	}

	return h.src
}

func (d *Detector) Detect(ctx context.Context, events []vulncore.ExecEvent) []vulncore.Hit {
	src := d.Source()
	if src == nil || len(events) == 0 {
		return nil
	}

	byModule, err := src.RecordsFor(ctx, DistinctModules(events))
	if err != nil {
		return nil
	}

	var hits []vulncore.Hit
	for _, ev := range events {
		matches, _ := osv.MatchRecords(ev, byModule[ev.Module])
		for _, m := range matches {
			hits = append(hits, hitOf(ev, m))
		}
	}

	return hits
}

func hitOf(ev vulncore.ExecEvent, m osv.Match) vulncore.Hit {
	return vulncore.Hit{
		Timestamp: eventTime(ev),
		Service:   ev.Service,
		OSVID:     m.OSVID,
		Symbol:    ev.Symbol,
		Package:   ev.Package,
		Module:    ev.Module,
		Version:   ev.Version,
		Severity:  m.Severity,
		MatchKind: m.MatchKind,
		Samples:   ev.Samples,
		Observer:  ev.Observer,
	}
}

func eventTime(ev vulncore.ExecEvent) time.Time {
	if ev.Timestamp.IsZero() {
		return time.Now()
	}

	return ev.Timestamp
}

func DistinctModules(events []vulncore.ExecEvent) []string {
	seen := make(map[string]struct{}, len(events))
	out := make([]string, 0, len(events))

	for _, ev := range events {
		if ev.Module == "" {
			continue
		}
		if _, dup := seen[ev.Module]; dup {
			continue
		}

		seen[ev.Module] = struct{}{}
		out = append(out, ev.Module)
	}

	return out
}
