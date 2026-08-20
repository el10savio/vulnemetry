package lib

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	versioncollector "github.com/prometheus/client_golang/prometheus/collectors/version"
	"golang.org/x/sync/errgroup"

	"github.com/el10savio/vulnemetry/vulncollector/infra/indexstore"
	"github.com/el10savio/vulnemetry/vulncollector/pkg/metrics"
	"github.com/el10savio/vulnemetry/vulnmatch"
)

const indexObserveInterval = 30 * time.Second

type Config struct {
	PGDSN         string
	VulnDBRefresh time.Duration
	SeriesTTL     time.Duration
	MaxSeries     int
	Logger        *slog.Logger
}

type Collector struct {
	Registry *prometheus.Registry
	Index    *vulnmatch.Consumer
	Ingest   *Ingest
	store    indexstore.Store
	report   *reporter
}

func New(ctx context.Context, cfg Config) (*Collector, error) {
	a := &Collector{Registry: newRegistry()}

	index, store, err := openIndex(ctx, cfg)
	if err != nil {
		return nil, err
	}
	a.Index, a.store = index, store

	if err := a.startReporting(cfg); err != nil {
		store.Close()

		return nil, err
	}

	a.Ingest = &Ingest{match: index, report: a.report}

	return a, nil
}

func (c *Collector) Run(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)

	g.Go(func() error { return c.Index.Run(ctx) })
	g.Go(func() error { c.observeIndex(ctx); return nil })

	return g.Wait()
}

func (c *Collector) observeIndex(ctx context.Context) {
	c.publish(ctx)

	tick := time.NewTicker(indexObserveInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.publish(ctx)
		}
	}
}

func (c *Collector) publish(ctx context.Context) {
	st, err := c.indexStats(ctx)
	if err != nil {
		c.report.indexUnreadable()

		return
	}

	c.report.index(st)
}

func (c *Collector) startReporting(cfg Config) error {
	fleet := metrics.New(
		metrics.WithTTL(cfg.SeriesTTL),
		metrics.WithMaxSeries(cfg.MaxSeries),
	)
	if err := c.Registry.Register(fleet); err != nil {
		return fmt.Errorf("register metrics: %w", err)
	}
	c.report = newReporter(fleet)

	return nil
}

func newRegistry() *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		versioncollector.NewCollector("vulnexec"),
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	return reg
}
