package vulndb

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

func TestFetch(t *testing.T) {
	type args struct {
		event vulncore.ExecEvent
	}
	type want struct {
		count         int
		osvIDs        []string
		severity      string
		ungradedEntry string
		err           string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a live fetch indexes every entry and joins the severities it has",
			args: args{event: vulncore.ExecEvent{
				Module: "golang.org/x/text", Version: "0.3.6",
				Package: "golang.org/x/text/language",
				Symbol:  "golang.org/x/text/language.Parse",
				GOOS:    "linux", GOARCH: "amd64",
			}},
			want: want{
				count:         3,
				osvIDs:        []string{"GO-2021-0113"},
				severity:      "HIGH",
				ungradedEntry: osv.SeverityUnknown,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newUpstream(t).serve(t)

			db, err := f.Fetch(context.Background())
			require.NoError(t, err)
			require.NotNil(t, db)

			matches, _ := db.Match(tt.args.event)

			got := want{count: db.Count(), ungradedEntry: db.Severity("GO-2023-1571")}
			for _, m := range matches {
				got.osvIDs = append(got.osvIDs, m.OSVID)
				got.severity = m.Severity
			}
			got.err = upstreamErr(f, err)

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFetchSkipsTheDownloadWhenUpstreamIsUnchanged(t *testing.T) {
	type args struct {
		newStamp   string
		newReports map[string]string
	}
	type want struct {
		firstCount  int
		secondIsNil bool
		thirdCount  int

		dbHits       int
		severityHits int
		indexHits    int
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "unchanged, then changed",
			args: args{
				newStamp: "2024-05-21T00:00:00Z",
				newReports: map[string]string{
					"GO-2021-0113": reportText,
					"GO-2020-0036": reportYAML,
					"GO-2023-1571": reportStdlib,
					"GO-2026-9999": `{"id": "GO-2026-9999", "affected": [{"package": {"name": "example.com/new"},
					  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}`,
				},
			},
			want: want{
				firstCount: 3, secondIsNil: true, thirdCount: 4,
				dbHits: 2, severityHits: 2, indexHits: 3,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := newUpstream(t)
			f := up.serve(t)

			var got want

			first, err := f.Fetch(context.Background())
			require.NoError(t, err)
			require.NotNil(t, first)
			got.firstCount = first.Count()

			second, err := f.Fetch(context.Background())
			require.NoError(t, err)
			got.secondIsNil = second == nil

			up.modified = tt.args.newStamp
			up.dbBody = zipReports(t, tt.args.newReports, nil)

			third, err := f.Fetch(context.Background())
			require.NoError(t, err)
			require.NotNil(t, third)
			got.thirdCount = third.Count()

			got.dbHits, got.severityHits, got.indexHits = up.dbHits, up.severityHits, up.indexHits

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFetchAlwaysDownloadsWhenUpstreamReportsNoStamp(t *testing.T) {
	type args struct {
		stamp   string
		fetches int
	}
	type want struct {
		nonNilFetches int
		dbHits        int
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "no stamp means every fetch downloads",
			args: args{stamp: "", fetches: 3},
			want: want{nonNilFetches: 3, dbHits: 3},
		},
		{
			name: "a stamp means only the first fetch downloads",
			args: args{stamp: "2024-05-20T00:00:00Z", fetches: 3},
			want: want{nonNilFetches: 1, dbHits: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := newUpstream(t)
			up.modified = tt.args.stamp
			f := up.serve(t)

			var got want
			for i := 0; i < tt.args.fetches; i++ {
				db, err := f.Fetch(context.Background())
				require.NoError(t, err)
				if db != nil {
					got.nonNilFetches++
				}
			}
			got.dbHits = up.dbHits

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFetchSurvivesAFailedSeverityJoin(t *testing.T) {
	type args struct{}
	type want struct {
		count    int
		severity string
		err      string
	}

	tests := []struct {
		name  string
		args  args
		mocks func(t *testing.T, u *upstream)
		want  want
	}{
		{
			name:  "the severity archive is unavailable",
			args:  args{},
			mocks: func(_ *testing.T, u *upstream) { u.severityStatus = http.StatusInternalServerError },
			want:  want{count: 3, severity: osv.SeverityUnknown},
		},
		{
			name:  "the severity archive is not a zip",
			args:  args{},
			mocks: func(_ *testing.T, u *upstream) { u.severityBody = []byte("not a zip file") },
			want:  want{count: 3, severity: osv.SeverityUnknown},
		},
		{
			name: "a record in the severity archive is malformed",
			args: args{},
			mocks: func(t *testing.T, u *upstream) {
				u.severityBody = zipSeverities(t, defaultSeverityRecords(),
					map[string]string{"broken.json": `{"id": `})
			},
			want: want{count: 3, severity: osv.SeverityUnknown},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := newUpstream(t)
			tt.mocks(t, up)
			f := up.serve(t)

			db, err := f.Fetch(context.Background())
			require.NoError(t, err)
			require.NotNil(t, db)

			assert.Equal(t, tt.want, want{
				count:    db.Count(),
				severity: db.Severity("GO-2021-0113"),
				err:      upstreamErr(f, err),
			})
		})
	}
}

func TestFetchFailsWhenTheDatabaseIsUnusable(t *testing.T) {
	type args struct{}
	type want struct {
		db  bool
		err string
	}

	tests := []struct {
		name  string
		args  args
		mocks func(t *testing.T, u *upstream)
		want  want
	}{
		{
			name:  "the index is unavailable",
			args:  args{},
			mocks: func(_ *testing.T, u *upstream) { u.indexStatus = http.StatusServiceUnavailable },
			want:  want{err: "fetch <index>: 503 Service Unavailable"},
		},
		{
			name:  "the index is not json",
			args:  args{},
			mocks: func(_ *testing.T, u *upstream) { u.indexBody = []byte("<html>maintenance</html>") },
			want: want{
				err: "decode db index: invalid character '<' looking for beginning of value",
			},
		},
		{
			name:  "the archive is unavailable",
			args:  args{},
			mocks: func(_ *testing.T, u *upstream) { u.dbStatus = http.StatusNotFound },
			want:  want{err: "fetch <db>: 404 Not Found"},
		},
		{
			name:  "the archive is not a zip",
			args:  args{},
			mocks: func(_ *testing.T, u *upstream) { u.dbBody = []byte("not a zip") },
			want:  want{err: "open <db> as zip: zip: not a valid zip file"},
		},
		{
			name: "a report in the archive is malformed",
			args: args{},
			mocks: func(t *testing.T, u *upstream) {
				u.dbBody = zipReports(t, map[string]string{"GO-2021-0113": `{"id": `}, nil)
			},
			want: want{err: "decode ID/GO-2021-0113.json: unexpected EOF"},
		},
		{
			name: "the archive contains no GO- reports",
			args: args{},
			mocks: func(t *testing.T, u *upstream) {
				u.dbBody = zipReports(t, nil, map[string]string{
					"ID/index.json": `{"id": "not-a-go-report"}`,
				})
			},
			want: want{err: "go vulnerability database archive contained no GO- reports"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := newUpstream(t)
			tt.mocks(t, up)
			f := up.serve(t)

			db, err := f.Fetch(context.Background())

			assert.Equal(t, tt.want, want{db: db != nil, err: upstreamErr(f, err)})
		})
	}
}

func TestGoVulnDBIgnoresNonReports(t *testing.T) {
	type args struct {
		reports map[string]string
		extra   map[string]string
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
			name: "index files, prose and non-GO ids are all skipped",
			args: args{reports: defaultReports(), extra: map[string]string{
				"index/db.json":       `{"modified": "2024-05-20T00:00:00Z"}`,
				"index/modules.json":  `[]`,
				"ID/README.md":        "not json",
				"ID/GHSA-xxxx.json":   `{"id": "GHSA-xxxx"}`,
				"elsewhere/GO-1.json": reportText,
			}},
			want: want{ids: []string{"GO-2020-0036", "GO-2021-0113", "GO-2023-1571"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := newUpstream(t)
			up.dbBody = zipReports(t, tt.args.reports, tt.args.extra)
			f := up.serve(t)

			entries, err := f.GoVulnDB(context.Background())

			var got want
			for _, e := range entries {
				got.ids = append(got.ids, e.ID)
			}
			sort.Strings(got.ids)
			got.err = upstreamErr(f, err)

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSeverities(t *testing.T) {
	type args struct {
		records []osvRecord
		extra   map[string]string
	}
	type want struct {
		severities map[string]string
		err        string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the join keeps only what it can actually grade",
			args: args{
				records: []osvRecord{
					ghsa("GHSA-aaaa", "CRITICAL"),
					ghsa("GHSA-bbbb", "LOW"),
					ghsa("GHSA-empty", ""),
					goRecord("GO-FIRST-ALIAS", "GHSA-aaaa", "GHSA-bbbb"),
					goRecord("GO-SECOND-ALIAS", "CVE-2021-1", "GHSA-bbbb"),
					goRecord("GO-NO-GHSA", "CVE-2021-2"),
					goRecord("GO-UNKNOWN-GHSA", "GHSA-never-published"),
					goRecord("GO-UNGRADED-GHSA", "GHSA-empty"),
					goRecord("GO-NO-ALIASES"),
				},
				extra: map[string]string{"README.md": "not json"},
			},
			want: want{severities: map[string]string{
				"GO-FIRST-ALIAS":  "CRITICAL",
				"GO-SECOND-ALIAS": "LOW",
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := newUpstream(t)
			up.severityBody = zipSeverities(t, tt.args.records, tt.args.extra)
			f := up.serve(t)

			severities, err := f.Severities(context.Background())

			assert.Equal(t, tt.want, want{
				severities: severities,
				err:        upstreamErr(f, err),
			})
		})
	}
}

func TestCheckModified(t *testing.T) {
	type args struct {
		body   []byte
		status int
	}
	type want struct {
		modified string
		err      string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a stamp is returned",
			args: args{body: []byte(`{"modified": "2024-05-20T00:00:00Z"}`)},
			want: want{modified: "2024-05-20T00:00:00Z"},
		},
		{
			name: "an index with no stamp yields an empty string",
			args: args{body: []byte(`{}`)},
			want: want{modified: ""},
		},
		{
			name: "unknown fields are ignored",
			args: args{body: []byte(`{"modified": "2024-05-20T00:00:00Z", "something_new": {"a": 1}}`)},
			want: want{modified: "2024-05-20T00:00:00Z"},
		},
		{
			name: "malformed json is an error",
			args: args{body: []byte(`{"modified":`)},
			want: want{err: "decode db index: unexpected end of JSON input"},
		},
		{
			name: "an html error page is an error",
			args: args{body: []byte(`<html>502</html>`)},
			want: want{err: "decode db index: invalid character '<' looking for beginning of value"},
		},
		{
			name: "a non-200 response is an error",
			args: args{status: http.StatusBadGateway},
			want: want{err: "fetch <index>: 502 Bad Gateway"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := newUpstream(t)
			up.indexBody = tt.args.body
			if tt.args.status != 0 {
				up.indexStatus = tt.args.status
			}
			f := up.serve(t)

			modified, err := f.CheckModified(context.Background())

			assert.Equal(t, tt.want, want{
				modified: modified,
				err:      upstreamErr(f, err),
			})
		})
	}
}

func TestFetchHonoursContextCancellation(t *testing.T) {
	type args struct {
		cancelled bool
	}
	type want struct {
		db         bool
		isCanceled bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an already-cancelled context aborts the fetch",
			args: args{cancelled: true},
			want: want{db: false, isCanceled: true},
		},
		{
			name: "a live context completes the fetch",
			args: args{cancelled: false},
			want: want{db: true, isCanceled: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newUpstream(t).serve(t)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.args.cancelled {
				cancel()
			}

			db, err := f.Fetch(ctx)

			assert.Equal(t, tt.want, want{
				db:         db != nil,
				isCanceled: errors.Is(err, context.Canceled),
			})
		})
	}
}
