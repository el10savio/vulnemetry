package pgsource

// The single-row table that says what the stored index IS: how many entries, when it
// was written, and which upstream revision it came from

import (
	"context"
	"fmt"
	"time"
)

func (s *Store) UpstreamModified(ctx context.Context) (string, error) {
	var modified *string
	err := s.db.QueryRow(ctx, `SELECT upstream_modified FROM vulndb_meta WHERE id = 1`).Scan(&modified)
	if err != nil {
		return "", err
	}

	return deref(modified), nil
}

func (s *Store) IsPopulated(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT COALESCE((SELECT entries FROM vulndb_meta WHERE id = 1), 0)`).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("read vulndb meta: %w", err)
	}

	return n > 0, nil
}

func (s *Store) Entries(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT entries FROM vulndb_meta WHERE id = 1`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("read vulndb meta: %w", err)
	}

	return n, nil
}

func (s *Store) SyncedAt(ctx context.Context) (time.Time, error) {
	var t time.Time
	err := s.db.QueryRow(ctx, `SELECT synced_at FROM vulndb_meta WHERE id = 1`).Scan(&t)

	return t, err
}
