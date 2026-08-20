package lib

import (
	"errors"
	"time"

	"github.com/el10savio/vulnemetry/vulncollector/pkg/metrics"
	"github.com/el10savio/vulnemetry/vulnmatch"
)

type readStats struct {
	Target string
	Frames int
	Hits   int
	Err    error
}

type reporter struct {
	reg *metrics.Registry
}

func newReporter(reg *metrics.Registry) *reporter { return &reporter{reg: reg} }

func (r *reporter) fleet(service, replica, bootID string, counted []vulnmatch.CountedHit) {
	r.reg.SetFleet(service, replica, bootID, metrics.RowsFrom(counted))
}

func (r *reporter) read(s readStats) {
	switch {
	case s.Err == nil:
		r.reg.ObserveRead(s.Frames)
	case errors.Is(s.Err, errUnreachable):
		r.reg.ObserveReadFailure(s.Target, metrics.ReasonUnreachable)
	default:
		r.reg.ObserveReadFailure(s.Target, metrics.ReasonUnmatched)
	}
}

func (r *reporter) export(target string, scraped time.Time) bool {
	return r.reg.ObserveExport(target, scraped)
}

func (r *reporter) indexUnreadable() {
	r.reg.ObserveIndexUnreadable()
}

func (r *reporter) index(st indexStats) {
	r.reg.ObserveIndex(st.Entries, st.Revision, st.Synced)
}
