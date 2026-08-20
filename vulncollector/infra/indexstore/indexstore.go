package indexstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/el10savio/vulnemetry/vulnmatch"
	"github.com/el10savio/vulnemetry/vulnmatch/pgsource"
)

const (
	defaultMaxConns    = 8
	defaultMaxConnIdle = 5 * time.Minute
)

type Store interface {
	vulnmatch.SharedStore

	SyncedAt(ctx context.Context) (time.Time, error)
	Close()
}

type store struct {
	*pgsource.Store

	pool *pgxpool.Pool
}

func (s *store) Close() { s.pool.Close() }

func Open(ctx context.Context, dsn string) (Store, error) {
	pool, err := connect(ctx, dsn)
	if err != nil {
		return nil, err
	}

	if err := pgsource.Migrate(ctx, pool); err != nil {
		pool.Close()

		return nil, err
	}

	return &store{Store: pgsource.New(pool), pool: pool}, nil
}

func connect(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := poolConfig(dsn)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect vulnerability database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()

		return nil, fmt.Errorf("reach vulnerability database: %w", err)
	}

	return pool, nil
}

func poolConfig(dsn string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("parse vulnerability database dsn: not a valid Postgres connection string")
	}

	if !strings.Contains(dsn, "pool_max_conns") {
		cfg.MaxConns = defaultMaxConns
	}
	if !strings.Contains(dsn, "pool_max_conn_idle_time") {
		cfg.MaxConnIdleTime = defaultMaxConnIdle
	}

	return cfg, nil
}

var _ Store = (*store)(nil)
