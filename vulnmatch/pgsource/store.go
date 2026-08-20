package pgsource

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/el10savio/vulnemetry/vulnmatch/config"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

type Querier interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

type Store struct {
	db Querier

	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store { return &Store{db: pool} }

func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := Connect(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}

	return &Store{db: pool, pool: pool}, nil
}

func (s *Store) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

func newQueryStore(q Querier) *Store { return &Store{db: q} }

var (
	_ osv.Source         = (*Store)(nil)
	_ config.SharedStore = (*Store)(nil)
)

func nullable(s string) any {
	if s == "" {
		return nil
	}

	return s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}

	return *s
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}

	return s
}
