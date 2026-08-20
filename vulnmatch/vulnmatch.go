package vulnmatch

// The consuming half, as a library: execution events in, vulnerability hits out.

//go:generate go tool mockgen -destination=mock_fetcher_test.go -package=vulnmatch github.com/el10savio/vulnemetry/vulnmatch/vulndb Fetcher

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/config"
	"github.com/el10savio/vulnemetry/vulnmatch/detect"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
	"github.com/el10savio/vulnemetry/vulnmatch/vulndb"
)

type (
	Config      = config.Config
	SharedStore = config.SharedStore
	Upstream    = config.Upstream
	HTTPDoer    = config.HTTPDoer
)

const (
	DefaultRefresh      = config.DefaultRefresh
	DefaultBootTimeout  = config.DefaultBootTimeout
	DefaultFetchTimeout = config.DefaultFetchTimeout
)

var ErrNoIndex = errors.New("no vulnerability index installed; " +
	"matching now would report zero hits, which is not the same as no vulnerabilities")

type Consumer struct {
	detector  *detect.Detector
	refresher refresher
	ready     atomic.Bool
	log       *slog.Logger
}

func New(ctx context.Context, cfg Config) (*Consumer, error) {
	res := cfg.Resolve()

	c := &Consumer{log: res.Logger}

	if cfg.Shared == nil {
		return nil, errors.New("no shared store; matching against no index reports " +
			"zero hits, which is indistinguishable from nothing vulnerable running")
	}

	if err := c.useShared(ctx, res); err != nil {
		return nil, err
	}

	return c, nil
}

func (c *Consumer) useShared(ctx context.Context, res config.Resolved) error {
	sr := vulndb.NewShared(res.Shared, res.Fetcher, res.Refresh, c.log)
	c.detector = detect.New(res.Shared)
	c.refresher = sr

	bootCtx, cancel := context.WithTimeout(ctx, res.BootTimeout)
	defer cancel()

	if err := sr.EnsurePopulated(bootCtx); err != nil {
		return fmt.Errorf("populate vulnerability database: %w", err)
	}
	c.ready.Store(true)

	n, _ := res.Shared.Entries(ctx)
	c.log.Info("vulnerability database: shared store (this replica holds no index)",
		"entries", n)

	return nil
}

func (c *Consumer) ConsumeEvents(ctx context.Context, events []vulncore.ExecEvent) ([]vulncore.Hit, error) {
	if !c.ready.Load() || c.detector.Source() == nil {
		return nil, ErrNoIndex
	}
	return c.detector.Detect(ctx, events), nil
}

func (c *Consumer) Ready() bool { return c.ready.Load() }

func (c *Consumer) Entries(ctx context.Context) (int, error) {
	src := c.detector.Source()
	if src == nil {
		return 0, ErrNoIndex
	}
	return src.Entries(ctx)
}

func (c *Consumer) SetSource(src osv.Source) {
	c.detector.SetSource(src)
	c.ready.Store(src != nil)
}
