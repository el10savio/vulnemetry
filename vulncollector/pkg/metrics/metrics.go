package metrics

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/el10savio/vulnemetry/vulnmatch"
)

const (
	DefaultTTL = 5 * time.Minute

	DefaultMaxSeries = 100_000
)

var (
	fleetLabels = []string{
		"service", "replica", "osv_id", "symbol", "package", "module",
		"version", "severity", "match_kind", "observer",
	}

	descHits = prometheus.NewDesc(
		"vulnexec_hits_total",
		"Observations of a known-vulnerable function executing.",
		fleetLabels, nil,
	)
	descSamples = prometheus.NewDesc(
		"vulnexec_samples_total",
		"Sampled time-weighted execution. NEVER sum across the observer label: "+
			"cpu weights are CPU time, goroutine weights are wall-clock occupancy.",
		fleetLabels, nil,
	)
	descFramesRead = prometheus.NewDesc(
		"vulnexec_frames_read_total",
		"Executing frames read from producers. Not 'received': the collector asks, and "+
			"the counters behind these frames stay in the producer either way.",
		nil, nil,
	)
	descReadFailures = prometheus.NewDesc(
		"vulnexec_target_read_failures_total",
		"Rounds that produced no fleet update, by reason. NOT data loss — the counters "+
			"are cumulative and still held by the producer, so the next round that "+
			"completes recovers everything missed. This is a staleness signal, and the "+
			"reason says which half to go and look at.",
		[]string{"target", "reason"}, nil,
	)
	descEvicted = prometheus.NewDesc(
		"vulnexec_series_evicted_total",
		"Series dropped after going untouched for the eviction TTL.",
		nil, nil,
	)
	descRejected = prometheus.NewDesc(
		"vulnexec_series_rejected_total",
		"New series refused because the live-series ceiling was reached.",
		nil, nil,
	)
	descLive = prometheus.NewDesc(
		"vulnexec_series_live",
		"Series currently held and exposed.",
		nil, nil,
	)
	descDBEntries = prometheus.NewDesc(
		"vulnexec_vulndb_entries",
		"Vulnerability index size, labelled by the revision this agent is matching against. "+
			"Collectors on one revision must agree; a split means they are not.",
		[]string{"revision"}, nil,
	)
	descDBRefresh = prometheus.NewDesc(
		"vulnexec_vulndb_refresh_timestamp_seconds",
		"When the vulnerability index was last confirmed fresh. Staleness here is "+
			"how a wedged agent becomes visible instead of silently under-reporting.",
		nil, nil,
	)
	descLastExport = prometheus.NewDesc(
		"vulnexec_last_export_timestamp_seconds",
		"When this collector last accepted an export. Zero means never. The reading "+
			"moved upstream, so nothing is checked at startup any more: a collector "+
			"nobody exports to looks exactly like a fleet with nothing vulnerable "+
			"executing, and this is the only thing that tells them apart.",
		nil, nil,
	)
	descDBReadable = prometheus.NewDesc(
		"vulnexec_vulndb_readable",
		"1 when this collector last read the vulnerability index successfully, 0 when it "+
			"could not. The entry and freshness gauges FREEZE at their last values rather "+
			"than falling, so without this there is no series that separates a database "+
			"this collector cannot reach from an index nobody has published to lately.",
		nil, nil,
	)
	descProducers = prometheus.NewDesc(
		"vulnexec_producers_reporting",
		"Producers whose latest export arrived within the series TTL and carried a "+
			"snapshot. A producer whose scrape failed is NOT counted, because a fleet "+
			"nobody can reach must never read as a clean one.",
		nil, nil,
	)
)

const (
	ReasonUnreachable = "unreachable"
	ReasonUnmatched   = "unmatched"
)

type key struct {
	service, replica                                                   string
	osvID, symbol, pkg, module, version, severity, matchKind, observer string
}

func (k key) values() []string {
	return []string{
		k.service, k.replica, k.osvID, k.symbol, k.pkg, k.module,
		k.version, k.severity, k.matchKind, k.observer,
	}
}

type bootKey struct{ service, replica string }

type failKey struct{ target, reason string }

type entry struct {
	hits    float64
	samples float64
	touched time.Time
}

type export struct {
	scraped  time.Time
	accepted time.Time
}

type failEntry struct {
	count   float64
	touched time.Time
}

type Registry struct {
	mu    sync.Mutex
	fleet map[key]*entry

	boots map[bootKey]string

	framesRead float64
	failures   map[failKey]*failEntry
	evicted    float64
	rejected   float64

	dbEntries  float64
	dbRevision string
	dbRefresh  float64
	dbReadable float64

	producers  map[string]*export
	lastExport float64

	ttl       time.Duration
	maxSeries int
	now       func() time.Time
}

type Option func(*Registry)

func WithTTL(d time.Duration) Option {
	return func(r *Registry) {
		if d > 0 {
			r.ttl = d
		}
	}
}

func WithMaxSeries(n int) Option {
	return func(r *Registry) {
		if n > 0 {
			r.maxSeries = n
		}
	}
}
func withClock(fn func() time.Time) Option { return func(r *Registry) { r.now = fn } }

func New(opts ...Option) *Registry {
	r := &Registry{
		fleet:     make(map[key]*entry),
		boots:     make(map[bootKey]string),
		failures:  make(map[failKey]*failEntry),
		producers: make(map[string]*export),
		ttl:       DefaultTTL,
		maxSeries: DefaultMaxSeries,
		now:       time.Now,

		dbReadable: 1,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

func (r *Registry) SetFleet(service, replica, bootID string, rows []FleetRow) {
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.rotateBootLocked(service, replica, bootID)

	for i := range rows {
		r.upsertLocked(service, replica, &rows[i], now)
	}
}

func (r *Registry) rotateBootLocked(service, replica, bootID string) {
	who := bootKey{service: service, replica: replica}
	if prev, ok := r.boots[who]; ok && prev != bootID {
		for k := range r.fleet {
			if k.service == service && k.replica == replica {
				delete(r.fleet, k)
			}
		}
	}

	r.boots[who] = bootID
}

func (r *Registry) upsertLocked(service, replica string, row *FleetRow, now time.Time) {
	k := key{
		service: service, replica: replica, osvID: row.OSVID, symbol: row.Symbol,
		pkg: row.Package, module: row.Module, version: row.Version,
		severity: row.Severity, matchKind: row.MatchKind, observer: row.Observer,
	}

	e, ok := r.fleet[k]
	if !ok {
		if e = r.admitLocked(k, now); e == nil {
			return
		}
	}

	e.hits = float64(row.Windows)
	e.samples = float64(row.Samples)
	e.touched = now
}

func (r *Registry) admitLocked(k key, now time.Time) *entry {
	if len(r.fleet) >= r.maxSeries {
		r.sweepLocked(now)
	}
	if len(r.fleet) >= r.maxSeries {
		r.rejected++
		return nil
	}

	e := &entry{}
	r.fleet[k] = e

	return e
}

type FleetRow struct {
	OSVID, Symbol, Package, Module, Version string
	Severity, MatchKind, Observer           string
	Windows, Samples                        uint64
}

func RowsFrom(counted []vulnmatch.CountedHit) []FleetRow {
	rows := make([]FleetRow, 0, len(counted))
	for i := range counted {
		h := counted[i].Hit
		rows = append(rows, FleetRow{
			OSVID: h.OSVID, Symbol: h.Symbol, Package: h.Package,
			Module: h.Module, Version: h.Version,
			Severity: h.Severity, MatchKind: h.MatchKind, Observer: h.Observer,
			Windows: counted[i].Windows, Samples: counted[i].Samples,
		})
	}

	return rows
}

func (r *Registry) ObserveRead(frames int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.framesRead += float64(frames)
}

func (r *Registry) ObserveReadFailure(target, reason string) {
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	k := failKey{target: target, reason: reason}
	e, ok := r.failures[k]
	if !ok {
		e = &failEntry{}
		r.failures[k] = e
	}

	e.count++
	e.touched = now
}

func (r *Registry) ObserveIndex(entries int, revision string, refreshed time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.dbReadable = 1
	r.dbEntries = float64(entries)
	r.dbRevision = revision
	if !refreshed.IsZero() {
		r.dbRefresh = float64(refreshed.UnixNano()) / 1e9
	}
}

func (r *Registry) ObserveIndexUnreadable() {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.dbReadable = 0
}

func (r *Registry) ObserveExport(producer string, scraped time.Time) bool {
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	e, ok := r.producers[producer]
	if !ok {
		e = &export{}
		r.producers[producer] = e
	}

	if !scraped.IsZero() {
		if !scraped.After(e.scraped) {
			return false
		}
		e.scraped = scraped
	}

	e.accepted = now
	r.lastExport = float64(now.UnixNano()) / 1e9

	return true
}

func (r *Registry) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{
		descHits, descSamples, descFramesRead, descReadFailures,
		descEvicted, descRejected, descLive, descDBEntries, descDBRefresh,
		descLastExport, descProducers, descDBReadable,
	} {
		ch <- d
	}
}

func (r *Registry) Collect(ch chan<- prometheus.Metric) {
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.sweepLocked(now)

	for k, e := range r.fleet {
		vals := k.values()
		ch <- prometheus.MustNewConstMetric(descHits, prometheus.CounterValue, e.hits, vals...)
		ch <- prometheus.MustNewConstMetric(descSamples, prometheus.CounterValue, e.samples, vals...)
	}

	ch <- prometheus.MustNewConstMetric(descFramesRead, prometheus.CounterValue, r.framesRead)
	for k, e := range r.failures {
		ch <- prometheus.MustNewConstMetric(
			descReadFailures, prometheus.CounterValue, e.count, k.target, k.reason)
	}
	ch <- prometheus.MustNewConstMetric(descEvicted, prometheus.CounterValue, r.evicted)
	ch <- prometheus.MustNewConstMetric(descRejected, prometheus.CounterValue, r.rejected)
	ch <- prometheus.MustNewConstMetric(descLive, prometheus.GaugeValue, float64(len(r.fleet)))
	ch <- prometheus.MustNewConstMetric(descLastExport, prometheus.GaugeValue, r.lastExport)
	ch <- prometheus.MustNewConstMetric(descProducers, prometheus.GaugeValue, float64(len(r.producers)))

	r.collectIndexLocked(ch)
}

func (r *Registry) collectIndexLocked(ch chan<- prometheus.Metric) {
	if r.dbRevision != "" || r.dbEntries > 0 {
		ch <- prometheus.MustNewConstMetric(descDBEntries, prometheus.GaugeValue, r.dbEntries, r.dbRevision)
	}

	ch <- prometheus.MustNewConstMetric(descDBRefresh, prometheus.GaugeValue, r.dbRefresh)
	ch <- prometheus.MustNewConstMetric(descDBReadable, prometheus.GaugeValue, r.dbReadable)
}

func (r *Registry) sweepLocked(now time.Time) {
	r.sweepFleetLocked(now)
	r.sweepProducersLocked(now)
	r.sweepFailuresLocked(now)
}

func (r *Registry) sweepFleetLocked(now time.Time) {
	for k, e := range r.fleet {
		if now.Sub(e.touched) > r.ttl {
			delete(r.fleet, k)
			r.evicted++
		}
	}
}

func (r *Registry) sweepFailuresLocked(now time.Time) {
	for k, e := range r.failures {
		if now.Sub(e.touched) > r.ttl {
			delete(r.failures, k)
		}
	}
}

func (r *Registry) sweepProducersLocked(now time.Time) {
	for p, e := range r.producers {
		if now.Sub(e.accepted) > r.ttl {
			delete(r.producers, p)
		}
	}
}

var _ prometheus.Collector = (*Registry)(nil)
