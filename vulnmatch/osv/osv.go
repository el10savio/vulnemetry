package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/el10savio/vulnemetry/vulncore"
)

type Entry struct {
	ID        string     `json:"id"`
	Aliases   []string   `json:"aliases"`
	Summary   string     `json:"summary"`
	Modified  time.Time  `json:"modified"`
	Withdrawn *time.Time `json:"withdrawn"`
	Affected  []Affected `json:"affected"`
}

type Affected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges            []Range `json:"ranges"`
	EcosystemSpecific struct {
		Imports []Import `json:"imports"`
	} `json:"ecosystem_specific"`
}

type Range struct {
	Type   string       `json:"type"`
	Events []RangeEvent `json:"events"`
}

type RangeEvent struct {
	Introduced string `json:"introduced"`
	Fixed      string `json:"fixed"`
}

type Import struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols"`
	GOOS    []string `json:"goos"`
	GOARCH  []string `json:"goarch"`
}

const SeverityUnknown = "unknown"

type DB struct {
	byModule  map[string][]Record
	severity  map[string]string
	entries   int
	ambiguous []string
}

func NewDB(entries []*Entry, severity map[string]string) *DB {
	db := &DB{
		byModule: make(map[string][]Record),
		severity: severity,
	}

	for _, e := range entries {
		if e.Withdrawn != nil {
			continue
		}

		db.entries++
		for i := range e.Affected {
			db.index(e, &e.Affected[i])
		}
	}

	return db
}

func (db *DB) index(e *Entry, a *Affected) {
	mod := a.Package.Name

	ranges := make([]Range, 0, len(a.Ranges))
	for _, r := range a.Ranges {
		if AmbiguousRange(r) {
			db.ambiguous = append(db.ambiguous, e.ID)
			continue
		}

		ranges = append(ranges, r)
	}

	db.byModule[mod] = append(db.byModule[mod], Record{
		OSVID:    e.ID,
		Severity: severityOf(db.severity, e.ID),
		Module:   mod,
		Ranges:   ranges,
		Imports:  a.EcosystemSpecific.Imports,
	})
}

func (db *DB) Records(module string) []Record { return db.byModule[module] }

func (db *DB) RecordsFor(_ context.Context, modules []string) (map[string][]Record, error) {
	out := make(map[string][]Record, len(modules))
	for _, m := range modules {
		if recs := db.byModule[m]; len(recs) > 0 {
			out[m] = recs
		}
	}

	return out, nil
}

func (db *DB) Entries(context.Context) (int, error) { return db.entries, nil }

func (db *DB) Count() int { return db.entries }

func (db *DB) Ambiguous() []string { return db.ambiguous }

func (db *DB) Match(ev vulncore.ExecEvent) ([]Match, MatchStats) {
	return MatchRecords(ev, db.byModule[ev.Module])
}

func (db *DB) Severity(osvID string) string { return severityOf(db.severity, osvID) }

func severityOf(m map[string]string, osvID string) string {
	if s, ok := m[osvID]; ok && s != "" {
		return s
	}

	return SeverityUnknown
}

var _ Source = (*DB)(nil)

func LoadEntriesFS(fsys fs.FS, dir string) ([]*Entry, error) {
	var entries []*Entry

	err := fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || path.Ext(p) != ".json" {
			return nil
		}

		e, err := decodeEntry(fsys, p)
		if err != nil {
			return err
		}
		if e == nil {
			return nil
		}

		entries = append(entries, e)

		return nil
	})
	if err != nil {
		return nil, err
	}

	return entries, nil
}

func decodeEntry(fsys fs.FS, p string) (*Entry, error) {
	b, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}

	var e Entry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("decode %s: %w", p, err)
	}

	if !strings.HasPrefix(e.ID, "GO-") {
		return nil, nil
	}

	return &e, nil
}
