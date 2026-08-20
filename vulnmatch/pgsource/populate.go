package pgsource

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

func (s *Store) Populate(ctx context.Context, entries []*osv.Entry, severity map[string]string, upstreamModified string) (int, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `TRUNCATE affected, affected_range, affected_import`); err != nil {
		return 0, fmt.Errorf("truncate: %w", err)
	}

	rows, count := flattenEntries(entries, severity)

	if err := copyAll(ctx, tx, rows); err != nil {
		return 0, err
	}

	if err := writeMeta(ctx, tx, count, upstreamModified); err != nil {
		return 0, err
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}

	return count, nil
}

type copyRows struct {
	affected [][]any
	ranges   [][]any
	imports  [][]any
}

func flattenEntries(entries []*osv.Entry, severity map[string]string) (copyRows, int) {
	var (
		rows   copyRows
		nextID int64
		count  int
	)

	for _, e := range entries {
		if e.Withdrawn != nil {
			continue
		}

		count++
		sev := severityOf(severity, e.ID)

		for i := range e.Affected {
			nextID++
			rows.add(nextID, e, &e.Affected[i], sev)
		}
	}

	return rows, count
}

func (r *copyRows) add(id int64, e *osv.Entry, a *osv.Affected, sev string) {
	r.affected = append(r.affected, []any{id, e.ID, a.Package.Name, sev})

	for ri, rng := range a.Ranges {
		if rng.Type != "" && rng.Type != "SEMVER" {
			continue
		}

		for ei, ev := range rng.Events {
			r.ranges = append(r.ranges, []any{
				id, ri, ei, nullable(ev.Introduced), nullable(ev.Fixed),
			})
		}
	}

	for ii, imp := range a.EcosystemSpecific.Imports {
		r.imports = append(r.imports, []any{
			id, ii, imp.Path,
			nonNilStrings(imp.Symbols), nonNilStrings(imp.GOOS), nonNilStrings(imp.GOARCH),
		})
	}
}

func copyAll(ctx context.Context, tx pgx.Tx, rows copyRows) error {
	if err := copyInto(ctx, tx, "affected",
		[]string{"id", "osv_id", "module", "severity"}, rows.affected); err != nil {
		return err
	}

	if err := copyInto(ctx, tx, "affected_range",
		[]string{"affected_id", "range_idx", "event_idx", "introduced", "fixed"}, rows.ranges); err != nil {
		return err
	}

	return copyInto(ctx, tx, "affected_import",
		[]string{"affected_id", "import_idx", "path", "symbols", "goos", "goarch"}, rows.imports)
}

func writeMeta(ctx context.Context, tx pgx.Tx, count int, upstreamModified string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO vulndb_meta (id, entries, synced_at, upstream_modified)
		VALUES (1, $1, $2, $3)
		ON CONFLICT (id) DO UPDATE
		SET entries = EXCLUDED.entries,
		    synced_at = EXCLUDED.synced_at,
		    upstream_modified = EXCLUDED.upstream_modified`,
		count, time.Now(), nullable(upstreamModified))
	if err != nil {
		return fmt.Errorf("write meta: %w", err)
	}

	return nil
}

func severityOf(severity map[string]string, osvID string) string {
	if s, ok := severity[osvID]; ok && s != "" {
		return s
	}

	return osv.SeverityUnknown
}

func copyInto(ctx context.Context, tx pgx.Tx, table string, cols []string, rows [][]any) error {
	if len(rows) == 0 {
		return nil
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{table}, cols, pgx.CopyFromRows(rows))
	if err != nil {
		return fmt.Errorf("copy into %s: %w", table, err)
	}

	return nil
}
