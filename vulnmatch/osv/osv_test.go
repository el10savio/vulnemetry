package osv

import (
	"context"
	"encoding/json"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustEntry(t *testing.T, raw string) *Entry {
	t.Helper()
	var e Entry
	require.NoError(t, json.Unmarshal([]byte(raw), &e))
	return &e
}

func TestNewDBIndexing(t *testing.T) {
	type args struct {
		entries  []*Entry
		severity map[string]string
	}
	type want struct {
		count   int
		entries int
		modules map[string]int
	}

	withdrawnAt := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
	open := []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "no entries",
			args: args{},
			want: want{count: 0, entries: 0, modules: map[string]int{}},
		},
		{
			name: "one entry, one affected module",
			args: args{entries: []*Entry{{
				ID: "GO-2021-0113",
				Affected: []Affected{{
					Package: affectedPackage("golang.org/x/text"), Ranges: open,
				}},
			}}},
			want: want{count: 1, entries: 1, modules: map[string]int{"golang.org/x/text": 1}},
		},
		{
			name: "one entry affecting two modules is indexed under both",
			args: args{entries: []*Entry{{
				ID: "GO-2020-0036",
				Affected: []Affected{
					{Package: affectedPackage("gopkg.in/yaml.v2"), Ranges: open},
					{Package: affectedPackage("github.com/go-yaml/yaml"), Ranges: open},
				},
			}}},
			want: want{count: 1, entries: 1, modules: map[string]int{
				"gopkg.in/yaml.v2":        1,
				"github.com/go-yaml/yaml": 1,
			}},
		},
		{
			name: "two entries affecting the same module",
			args: args{entries: []*Entry{
				{ID: "GO-A", Affected: []Affected{{Package: affectedPackage("m"), Ranges: open}}},
				{ID: "GO-B", Affected: []Affected{{Package: affectedPackage("m"), Ranges: open}}},
			}},
			want: want{count: 2, entries: 2, modules: map[string]int{"m": 2}},
		},
		{
			name: "withdrawn entries are neither counted nor indexed",
			args: args{entries: []*Entry{
				{ID: "GO-LIVE", Affected: []Affected{{Package: affectedPackage("m"), Ranges: open}}},
				{ID: "GO-GONE", Withdrawn: &withdrawnAt,
					Affected: []Affected{{Package: affectedPackage("m"), Ranges: open}}},
			}},
			want: want{count: 1, entries: 1, modules: map[string]int{"m": 1}},
		},
		{
			name: "entry with no affected blocks is counted but indexes nothing",
			args: args{entries: []*Entry{{ID: "GO-EMPTY"}}},
			want: want{count: 1, entries: 1, modules: map[string]int{}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := NewDB(tt.args.entries, tt.args.severity)

			n, err := db.Entries(context.Background())
			require.NoError(t, err)

			got := want{count: db.Count(), entries: n, modules: map[string]int{}}
			for module := range db.byModule {
				got.modules[module] = len(db.Records(module))
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSeverityJoin(t *testing.T) {
	type args struct {
		severity map[string]string
		osvID    string
	}
	type want struct {
		fromDB     string
		fromRecord string
	}

	graded := map[string]string{"GO-GRADED": "CRITICAL", "GO-BLANK": ""}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a graded entry carries its severity onto every record",
			args: args{severity: graded, osvID: "GO-GRADED"},
			want: want{fromDB: "CRITICAL", fromRecord: "CRITICAL"},
		},
		{
			name: "an entry missing from the map buckets to unknown",
			args: args{severity: graded, osvID: "GO-UNGRADED"},
			want: want{fromDB: SeverityUnknown, fromRecord: SeverityUnknown},
		},
		{
			name: "an entry graded with an empty string buckets to unknown",
			args: args{severity: graded, osvID: "GO-BLANK"},
			want: want{fromDB: SeverityUnknown, fromRecord: SeverityUnknown},
		},
		{
			name: "an entry that was never indexed buckets to unknown",
			args: args{severity: graded, osvID: "GO-NEVER-HEARD-OF"},
			want: want{fromDB: SeverityUnknown, fromRecord: ""},
		},
		{
			name: "a nil severity map is tolerated rather than panicking",
			args: args{severity: nil, osvID: "GO-GRADED"},
			want: want{fromDB: SeverityUnknown, fromRecord: SeverityUnknown},
		},
	}

	open := []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := NewDB([]*Entry{
				{ID: "GO-GRADED", Affected: []Affected{{Package: affectedPackage("m"), Ranges: open}}},
				{ID: "GO-UNGRADED", Affected: []Affected{{Package: affectedPackage("m"), Ranges: open}}},
				{ID: "GO-BLANK", Affected: []Affected{{Package: affectedPackage("m"), Ranges: open}}},
			}, tt.args.severity)

			got := want{fromDB: db.Severity(tt.args.osvID)}
			for _, rec := range db.Records("m") {
				if rec.OSVID == tt.args.osvID {
					got.fromRecord = rec.Severity
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

const snapshotEntry = `{
  "id": "GO-2021-0113",
  "aliases": ["CVE-2021-38561"],
  "summary": "Out-of-bounds read",
  "modified": "2024-01-02T03:04:05Z",
  "affected": [{
    "package": {"name": "golang.org/x/text", "ecosystem": "Go"},
    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.7"}]}],
    "ecosystem_specific": {"imports": [{
      "path": "golang.org/x/text/language", "symbols": ["Parse"]
    }]}
  }]
}`

func TestLoadEntriesFS(t *testing.T) {
	type args struct {
		fsys fstest.MapFS
		dir  string
	}
	type want struct {
		ids []string
		err string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a flat directory of reports",
			args: args{dir: "ID", fsys: fstest.MapFS{
				"ID/GO-2021-0113.json": &fstest.MapFile{Data: []byte(snapshotEntry)},
			}},
			want: want{ids: []string{"GO-2021-0113"}},
		},
		{
			name: "reports nested in subdirectories",
			args: args{dir: "ID", fsys: fstest.MapFS{
				"ID/2021/GO-2021-0113.json": &fstest.MapFile{Data: []byte(snapshotEntry)},
			}},
			want: want{ids: []string{"GO-2021-0113"}},
		},
		{
			name: "non-GO ids are skipped",
			args: args{dir: "ID", fsys: fstest.MapFS{
				"ID/GO-2021-0113.json": &fstest.MapFile{Data: []byte(snapshotEntry)},
				"ID/GHSA-xxxx.json":    &fstest.MapFile{Data: []byte(`{"id": "GHSA-xxxx"}`)},
				"ID/CVE-2021-1.json":   &fstest.MapFile{Data: []byte(`{"id": "CVE-2021-1"}`)},
			}},
			want: want{ids: []string{"GO-2021-0113"}},
		},
		{
			name: "non-json files are skipped",
			args: args{dir: "ID", fsys: fstest.MapFS{
				"ID/GO-2021-0113.json": &fstest.MapFile{Data: []byte(snapshotEntry)},
				"ID/README.md":         &fstest.MapFile{Data: []byte("not json")},
				"ID/index":             &fstest.MapFile{Data: []byte("also not json")},
			}},
			want: want{ids: []string{"GO-2021-0113"}},
		},
		{
			name: "an empty directory yields no entries and no error",
			args: args{dir: "ID", fsys: fstest.MapFS{
				"ID/.keep": &fstest.MapFile{Data: []byte("")},
			}},
			want: want{ids: nil},
		},
		{
			name: "malformed json fails, naming the file",
			args: args{dir: "ID", fsys: fstest.MapFS{
				"ID/GO-2021-0113.json": &fstest.MapFile{Data: []byte(`{"id": `)},
			}},
			want: want{err: "decode ID/GO-2021-0113.json: unexpected end of JSON input"},
		},
		{
			name: "a missing directory is an error",
			args: args{dir: "ID", fsys: fstest.MapFS{
				"elsewhere/GO-1.json": &fstest.MapFile{Data: []byte(snapshotEntry)},
			}},
			want: want{err: "open ID: file does not exist"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries, err := LoadEntriesFS(tt.args.fsys, tt.args.dir)

			var got want
			for _, e := range entries {
				got.ids = append(got.ids, e.ID)
			}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNewDBIsDeterministic(t *testing.T) {
	entries := []*Entry{
		mustEntry(t, osvGO20210113),
		mustEntry(t, osvPackageLevel),
		mustEntry(t, osvStdlibTwoRanges),
	}
	severity := map[string]string{"GO-2021-0113": "HIGH"}

	first := NewDB(entries, severity)
	for i := 0; i < 20; i++ {
		again := NewDB(entries, severity)
		require.Equal(t, first.Count(), again.Count())
		for module := range first.byModule {
			assert.Equal(t, first.Records(module), again.Records(module))
		}
	}
}

func affectedPackage(name string) struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
} {
	return struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}{Name: name, Ecosystem: "Go"}
}
