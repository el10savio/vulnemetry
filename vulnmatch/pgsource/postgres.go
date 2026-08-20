package pgsource

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func Connect(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	cfg.MaxConns = 8
	cfg.MaxConnIdleTime = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return pool, nil
}

const schema = `
CREATE TABLE IF NOT EXISTS vulndb_meta (
    id                INT PRIMARY KEY DEFAULT 1,
    entries           INT NOT NULL,
    synced_at         TIMESTAMPTZ NOT NULL,
    upstream_modified TEXT,
    CONSTRAINT vulndb_meta_singleton CHECK (id = 1)
);

-- One row per (vulnerability, affected module) pair: the lookup shape, not the
-- OSV wire shape. severity is denormalised onto it so the hot-path query never
-- needs a second join.
CREATE TABLE IF NOT EXISTS affected (
    id       BIGINT PRIMARY KEY,
    osv_id   TEXT NOT NULL,
    module   TEXT NOT NULL,
    severity TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS affected_module_idx ON affected (module);

-- Range events kept in their original order. The semver comparison itself stays
-- in Go: Postgres has no semver type, and reimplementing that ordering in SQL
-- would fork the one piece of logic the whole system's correctness rests on.
CREATE TABLE IF NOT EXISTS affected_range (
    affected_id BIGINT NOT NULL REFERENCES affected (id) ON DELETE CASCADE,
    range_idx   INT NOT NULL,
    event_idx   INT NOT NULL,
    introduced  TEXT,
    fixed       TEXT
);
CREATE INDEX IF NOT EXISTS affected_range_affected_idx ON affected_range (affected_id);

-- Symbols/goos/goarch as arrays: one row per affected package, no join fan-out,
-- and an empty symbols array is exactly the package-level case that most Go OSV
-- entries are.
CREATE TABLE IF NOT EXISTS affected_import (
    affected_id BIGINT NOT NULL REFERENCES affected (id) ON DELETE CASCADE,
    import_idx  INT NOT NULL,
    path        TEXT NOT NULL,
    symbols     TEXT[] NOT NULL DEFAULT '{}',
    goos        TEXT[] NOT NULL DEFAULT '{}',
    goarch      TEXT[] NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS affected_import_affected_idx ON affected_import (affected_id);
`

func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := pool.Exec(ctx, schema); err != nil {
		return fmt.Errorf("create vulnerability schema: %w", err)
	}
	return nil
}
