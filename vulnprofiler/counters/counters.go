package counters

// One cumulative entry per symbol, version
// and observer, folded from each window and never cleared

import (
	"sort"
	"sync"
	"time"

	"github.com/el10savio/vulnemetry/vulncore"
)

type tableKey struct {
	symbol, pkg, module, version, observer string
}

type tableEntry struct {
	windows  uint64
	samples  uint64
	lastSeen time.Time
}

type Table struct {
	mu      sync.RWMutex
	entries map[tableKey]*tableEntry
}

func New() *Table {
	return &Table{entries: make(map[tableKey]*tableEntry)}
}

func (t *Table) Fold(events []vulncore.ExecEvent) {
	if len(events) == 0 {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	for i := range events {
		t.foldOneLocked(&events[i])
	}
}

func (t *Table) foldOneLocked(ev *vulncore.ExecEvent) {
	k := tableKey{
		symbol:   ev.Symbol,
		pkg:      ev.Package,
		module:   ev.Module,
		version:  ev.Version,
		observer: ev.Observer,
	}

	e, ok := t.entries[k]
	if !ok {
		e = &tableEntry{}
		t.entries[k] = e
	}

	e.windows++
	e.samples += uint64(ev.Samples)

	if ts := ev.Timestamp.Round(0); ts.After(e.lastSeen) {
		e.lastSeen = ts
	}
}

func (t *Table) Frames() []vulncore.FrameCount {
	t.mu.RLock()
	defer t.mu.RUnlock()

	out := make([]vulncore.FrameCount, 0, len(t.entries))
	for k, e := range t.entries {
		out = append(out, vulncore.FrameCount{
			Symbol:   k.symbol,
			Package:  k.pkg,
			Module:   k.module,
			Version:  k.version,
			Observer: k.observer,
			Windows:  e.windows,
			Samples:  e.samples,
			LastSeen: e.lastSeen,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Symbol != out[j].Symbol {
			return out[i].Symbol < out[j].Symbol
		}
		return out[i].Observer < out[j].Observer
	})
	return out
}

func (t *Table) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return len(t.entries)
}
