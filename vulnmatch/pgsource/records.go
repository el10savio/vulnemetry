package pgsource

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

func (s *Store) RecordsFor(ctx context.Context, modules []string) (map[string][]osv.Record, error) {
	if len(modules) == 0 {
		return nil, nil
	}

	rows, err := s.db.Query(ctx,
		`SELECT id, osv_id, module, severity FROM affected WHERE module = ANY($1)`, modules)
	if err != nil {
		return nil, fmt.Errorf("query affected: %w", err)
	}

	byID, ids, err := scanAffected(rows)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}

	if err := s.attachChildren(ctx, ids, byID); err != nil {
		return nil, err
	}

	out := groupByModule(ids, byID, len(modules))

	return out, nil
}

func scanAffected(rows pgx.Rows) (map[int64]*osv.Record, []int64, error) {
	byID := make(map[int64]*osv.Record)
	var ids []int64

	for rows.Next() {
		var id int64
		var rec osv.Record
		if err := rows.Scan(&id, &rec.OSVID, &rec.Module, &rec.Severity); err != nil {
			rows.Close()
			return nil, nil, fmt.Errorf("scan affected: %w", err)
		}

		r := rec
		byID[id] = &r
		ids = append(ids, id)
	}
	rows.Close()

	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate affected: %w", err)
	}

	return byID, ids, nil
}

func (s *Store) attachChildren(ctx context.Context, ids []int64, byID map[int64]*osv.Record) error {
	if err := s.attachRanges(ctx, ids, byID); err != nil {
		return err
	}

	return s.attachImports(ctx, ids, byID)
}

func groupByModule(ids []int64, byID map[int64]*osv.Record, modules int) map[string][]osv.Record {
	out := make(map[string][]osv.Record, modules)
	for _, id := range ids {
		r := byID[id]
		out[r.Module] = append(out[r.Module], *r)
	}

	return out
}

func (s *Store) attachRanges(ctx context.Context, ids []int64, byID map[int64]*osv.Record) error {
	rows, err := s.db.Query(ctx, `
		SELECT affected_id, range_idx, introduced, fixed
		FROM affected_range
		WHERE affected_id = ANY($1)
		ORDER BY affected_id, range_idx, event_idx`, ids)
	if err != nil {
		return fmt.Errorf("query ranges: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id                int64
			rangeIdx          int
			introduced, fixed *string
		)
		if err := rows.Scan(&id, &rangeIdx, &introduced, &fixed); err != nil {
			return fmt.Errorf("scan range: %w", err)
		}

		if rec, ok := byID[id]; ok {
			addRangeEvent(rec, rangeIdx, deref(introduced), deref(fixed))
		}
	}

	return rows.Err()
}

func addRangeEvent(rec *osv.Record, rangeIdx int, introduced, fixed string) {
	for len(rec.Ranges) <= rangeIdx {
		rec.Ranges = append(rec.Ranges, osv.Range{Type: "SEMVER"})
	}

	rec.Ranges[rangeIdx].Events = append(rec.Ranges[rangeIdx].Events, osv.RangeEvent{
		Introduced: introduced,
		Fixed:      fixed,
	})
}

func (s *Store) attachImports(ctx context.Context, ids []int64, byID map[int64]*osv.Record) error {
	rows, err := s.db.Query(ctx, `
		SELECT affected_id, path, symbols, goos, goarch
		FROM affected_import
		WHERE affected_id = ANY($1)
		ORDER BY affected_id, import_idx`, ids)
	if err != nil {
		return fmt.Errorf("query imports: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id  int64
			imp osv.Import
		)
		if err := rows.Scan(&id, &imp.Path, &imp.Symbols, &imp.GOOS, &imp.GOARCH); err != nil {
			return fmt.Errorf("scan import: %w", err)
		}

		if rec, ok := byID[id]; ok {
			rec.Imports = append(rec.Imports, imp)
		}
	}

	return rows.Err()
}
