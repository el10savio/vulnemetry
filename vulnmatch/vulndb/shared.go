package vulndb

// The refresh loop: one consumer keeping the shared index current

//go:generate go tool mockgen -source=shared.go -destination=mock_shared_test.go -package=vulndb -self_package=github.com/el10savio/vulnemetry/vulnmatch/vulndb

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

type SharedStore interface {
	osv.Source

	IsPopulated(ctx context.Context) (bool, error)
	UpstreamModified(ctx context.Context) (string, error)
	Populate(ctx context.Context, entries []*osv.Entry, severity map[string]string, upstreamModified string) (int, error)
}

type Shared struct {
	store    SharedStore
	fetcher  Fetcher
	interval time.Duration
	log      *slog.Logger

	retryDelay time.Duration

	syncing sync.Mutex
}

const defaultRetryDelay = 2 * time.Second

func NewShared(store SharedStore, f Fetcher, interval time.Duration, log *slog.Logger) *Shared {
	return &Shared{
		store:      store,
		fetcher:    f,
		interval:   interval,
		log:        log,
		retryDelay: defaultRetryDelay,
	}
}

func (r *Shared) EnsurePopulated(ctx context.Context) error {
	for {
		ok, err := r.store.IsPopulated(ctx)
		if err != nil {
			return fmt.Errorf("check vulnerability database: %w", err)
		}
		if ok {
			return nil
		}

		if err := r.sync(ctx); err != nil {
			r.log.Warn("initial vulnerability sync failed, retrying", "err", err)

			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(r.retryDelay):
			}
		}
	}
}

func (r *Shared) Run(ctx context.Context) {
	if r.interval < 0 {
		<-ctx.Done()
		return
	}
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.RefreshOnce(ctx); err != nil {
				r.log.Warn("vulnerability sync failed, continuing with the stored snapshot",
					"err", err)
			}
		}
	}
}

func (r *Shared) RefreshOnce(ctx context.Context) error {
	if !r.syncing.TryLock() {
		return nil
	}
	defer r.syncing.Unlock()

	return r.sync(ctx)
}

func (r *Shared) sync(ctx context.Context) error {
	modified, err := r.fetcher.CheckModified(ctx)
	if err != nil {
		return fmt.Errorf("read database index: %w", err)
	}

	stored, err := r.store.UpstreamModified(ctx)
	if err == nil && stored != "" && stored == modified {
		return nil
	}

	entries, err := r.fetcher.GoVulnDB(ctx)
	if err != nil {
		return err
	}
	severity, err := r.fetcher.Severities(ctx)
	if err != nil {
		r.log.Warn("severity join unavailable, entries will bucket as unknown", "err", err)
		severity = nil
	}

	n, err := r.store.Populate(ctx, entries, severity, modified)
	if err != nil {
		return err
	}

	r.log.Info("shared vulnerability database refreshed",
		"entries", n, "upstream_modified", modified)
	return nil
}
