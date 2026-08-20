package vulnmatch

import (
	"context"
	"errors"

	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

type refresher interface {
	Run(ctx context.Context)
	RefreshOnce(ctx context.Context) error
}

func (c *Consumer) Run(ctx context.Context) error {
	if c.refresher != nil {
		c.refresher.Run(ctx)
		return ctx.Err()
	}

	<-ctx.Done()

	return ctx.Err()
}

func (c *Consumer) RefreshOnce(ctx context.Context) error {
	if c.refresher == nil {
		return nil
	}
	return c.refresher.RefreshOnce(ctx)
}

func Fetch(ctx context.Context, cfg Config) (*osv.DB, error) {
	db, err := cfg.Resolve().Fetcher.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	if db == nil {
		return nil, errors.New("fetch vulnerability database: upstream returned no data")
	}
	return db, nil
}
