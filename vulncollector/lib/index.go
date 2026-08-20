package lib

import (
	"context"
	"errors"
	"time"

	"github.com/el10savio/vulnemetry/vulncollector/infra/indexstore"
	"github.com/el10savio/vulnemetry/vulnmatch"
)

type indexStats struct {
	Entries  int
	Revision string
	Synced   time.Time
}

func openIndex(ctx context.Context, cfg Config) (*vulnmatch.Consumer, indexstore.Store, error) {
	if cfg.PGDSN == "" {
		return nil, nil, errors.New("PGDSN is empty; matching against an empty index reports a clean fleet forever")
	}

	store, err := indexstore.Open(ctx, cfg.PGDSN)
	if err != nil {
		return nil, nil, err
	}

	index, err := vulnmatch.New(ctx, vulnmatch.Config{
		Shared:  store,
		Refresh: cfg.VulnDBRefresh,
		Logger:  cfg.Logger,
	})
	if err != nil {
		store.Close()

		return nil, nil, err
	}

	return index, store, nil
}

func (c *Collector) Close() error {
	c.store.Close()

	return nil
}

func (c *Collector) indexStats(ctx context.Context) (indexStats, error) {
	n, err := c.Index.Entries(ctx)
	if err != nil {
		return indexStats{}, err
	}

	st := indexStats{Entries: n}
	st.Revision, _ = c.store.UpstreamModified(ctx)
	st.Synced, _ = c.store.SyncedAt(ctx)

	return st, nil
}
