package osv

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

const (
	osvGO20210113 = `{
	  "id": "GO-2021-0113",
	  "aliases": ["CVE-2021-38561", "GHSA-ppp9-7jff-5vj2"],
	  "summary": "Out-of-bounds read in golang.org/x/text/language",
	  "affected": [{
	    "package": {"name": "golang.org/x/text", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.7"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "golang.org/x/text/language",
	      "symbols": ["MatchStrings", "MustParse", "Parse", "ParseAcceptLanguage"]
	    }]}
	  }]
	}`

	osvPackageLevel = `{
	  "id": "GO-2022-9999",
	  "aliases": ["GHSA-pkg1-pkg1-pkg1"],
	  "summary": "Package-level entry with no affected symbols",
	  "affected": [{
	    "package": {"name": "github.com/tidwall/gjson", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.3"}]}],
	    "ecosystem_specific": {"imports": [{"path": "github.com/tidwall/gjson"}]}
	  }]
	}`

	osvStdlibTwoRanges = `{
	  "id": "GO-2023-1571",
	  "aliases": ["CVE-2022-41723", "GHSA-vvpx-j8f3-3w6h"],
	  "summary": "Denial of service via crafted HTTP/2 stream in net/http",
	  "affected": [{
	    "package": {"name": "stdlib", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [
	      {"introduced": "0"}, {"fixed": "1.19.6"},
	      {"introduced": "1.20.0-0"}, {"fixed": "1.20.1"}
	    ]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "net/http",
	      "symbols": ["Transport.RoundTrip", "Server.Serve"]
	    }]}
	  }]
	}`

	osvWindowsOnly = `{
	  "id": "GO-2024-8888",
	  "summary": "Windows-only issue",
	  "affected": [{
	    "package": {"name": "github.com/tidwall/gjson", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.3"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "github.com/tidwall/gjson", "symbols": ["Get"], "goos": ["windows"]
	    }]}
	  }]
	}`

	osvWithdrawn = `{
	  "id": "GO-2020-0000",
	  "summary": "Withdrawn",
	  "withdrawn": "2021-01-01T00:00:00Z",
	  "affected": [{
	    "package": {"name": "golang.org/x/text", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
	    "ecosystem_specific": {"imports": [{"path": "golang.org/x/text/language", "symbols": ["Parse"]}]}
	  }]
	}`

	osvSecondTextEntry = `{
	  "id": "GO-2022-1059",
	  "affected": [{
	    "package": {"name": "golang.org/x/text", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.8"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "golang.org/x/text/language", "symbols": ["Parse", "ParseAcceptLanguage"]
	    }]}
	  }]
	}`
)

func testDB(t *testing.T, raw ...string) *DB {
	t.Helper()
	entries := make([]*Entry, 0, len(raw))
	for _, r := range raw {
		var e Entry
		require.NoError(t, json.Unmarshal([]byte(r), &e))
		entries = append(entries, &e)
	}
	return NewDB(entries, map[string]string{
		"GO-2021-0113": "HIGH",
		"GO-2023-1571": "MODERATE",
		"GO-2022-9999": "LOW",
	})
}

func execEvent(module, version, pkg, symbol string) vulncore.ExecEvent {
	return vulncore.ExecEvent{
		Service: "checkout-1", Module: module, Version: version,
		Package: pkg, Symbol: symbol, Samples: 5,
		GOOS: "linux", GOARCH: "amd64",
	}
}

func osvIDs(matches []Match) []string {
	var ids []string
	for _, m := range matches {
		ids = append(ids, m.OSVID)
	}
	return ids
}

func TestMatch(t *testing.T) {
	type args struct {
		event vulncore.ExecEvent
	}
	type want struct {
		osvIDs     []string
		kind       string
		severity   string
		symbolMiss int
	}

	db := testDB(t, osvGO20210113, osvPackageLevel, osvStdlibTwoRanges, osvWindowsOnly, osvWithdrawn)

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "symbol-level hit",
			args: args{event: execEvent(
				"golang.org/x/text", "0.3.6",
				"golang.org/x/text/language", "golang.org/x/text/language.Parse")},
			want: want{osvIDs: []string{"GO-2021-0113"}, kind: vulncore.MatchSymbol, severity: "HIGH"},
		},
		{
			name: "patched version is not affected",
			args: args{event: execEvent(
				"golang.org/x/text", "0.3.7",
				"golang.org/x/text/language", "golang.org/x/text/language.Parse")},
			want: want{},
		},
		{
			name: "affected module, unaffected symbol",
			args: args{event: execEvent(
				"golang.org/x/text", "0.3.6",
				"golang.org/x/text/language", "golang.org/x/text/language.Compose")},
			want: want{symbolMiss: 1},
		},
		{
			name: "package-level entry matches any symbol from the package",
			args: args{event: execEvent(
				"github.com/tidwall/gjson", "1.6.3",
				"github.com/tidwall/gjson", "github.com/tidwall/gjson.SomethingElse")},
			want: want{osvIDs: []string{"GO-2022-9999"}, kind: vulncore.MatchPackage, severity: "LOW"},
		},
		{
			name: "stdlib in the first affected interval",
			args: args{event: execEvent(
				vulncore.StdlibModule, "1.19.5", "net/http", "net/http.Transport.RoundTrip")},
			want: want{osvIDs: []string{"GO-2023-1571"}, kind: vulncore.MatchSymbol, severity: "MODERATE"},
		},
		{
			name: "stdlib in the second affected interval",
			args: args{event: execEvent(
				vulncore.StdlibModule, "1.20.0", "net/http", "net/http.Transport.RoundTrip")},
			want: want{osvIDs: []string{"GO-2023-1571"}, kind: vulncore.MatchSymbol, severity: "MODERATE"},
		},
		{
			name: "stdlib in the gap between affected intervals",
			args: args{event: execEvent(
				vulncore.StdlibModule, "1.19.6", "net/http", "net/http.Transport.RoundTrip")},
			want: want{},
		},
		{
			name: "stdlib after every affected interval",
			args: args{event: execEvent(
				vulncore.StdlibModule, "1.24.5", "net/http", "net/http.Transport.RoundTrip")},
			want: want{},
		},
		{
			name: "unknown module never matches",
			args: args{event: execEvent(
				"github.com/nowhere/absent", "1.0.0",
				"github.com/nowhere/absent", "github.com/nowhere/absent.Do")},
			want: want{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hits, stats := db.Match(tt.args.event)

			got := want{osvIDs: osvIDs(hits), symbolMiss: stats.ModuleHitSymbolMiss}
			if len(hits) == 1 {
				got.kind, got.severity = hits[0].MatchKind, hits[0].Severity
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestMatchHonoursPlatformConstraints(t *testing.T) {
	type args struct {
		goos string
	}
	type want struct {
		osvIDs     []string
		symbolMiss int
	}

	db := testDB(t, osvWindowsOnly)

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a windows-only entry does not fire on a linux binary",
			args: args{goos: "linux"},
			want: want{},
		},
		{
			name: "the same entry fires on a windows binary",
			args: args{goos: "windows"},
			want: want{osvIDs: []string{"GO-2024-8888"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := execEvent(
				"github.com/tidwall/gjson", "1.6.3",
				"github.com/tidwall/gjson", "github.com/tidwall/gjson.Get")
			ev.GOOS = tt.args.goos

			hits, stats := db.Match(ev)

			assert.Equal(t, tt.want, want{
				osvIDs:     osvIDs(hits),
				symbolMiss: stats.ModuleHitSymbolMiss,
			})
		})
	}
}

func TestNewDBRefusesToIndexWithdrawnEntries(t *testing.T) {
	type args struct {
		raw   []string
		event vulncore.ExecEvent
	}
	type want struct {
		count  int
		osvIDs []string
	}

	parse := execEvent(
		"golang.org/x/text", "0.3.6",
		"golang.org/x/text/language", "golang.org/x/text/language.Parse")

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a withdrawn entry is neither counted nor matchable",
			args: args{raw: []string{osvWithdrawn}, event: parse},
			want: want{},
		},
		{
			name: "a live entry alongside it is still indexed",
			args: args{raw: []string{osvWithdrawn, osvGO20210113}, event: parse},
			want: want{count: 1, osvIDs: []string{"GO-2021-0113"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := testDB(t, tt.args.raw...)
			hits, _ := db.Match(tt.args.event)

			assert.Equal(t, tt.want, want{count: db.Count(), osvIDs: osvIDs(hits)})
		})
	}
}

func TestSeverity(t *testing.T) {
	type args struct {
		raw   []string
		osvID string
	}
	type want struct {
		severity string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a severity present in the map is reported",
			args: args{raw: []string{osvGO20210113}, osvID: "GO-2021-0113"},
			want: want{severity: "HIGH"},
		},
		{
			name: "an entry missing from the map falls back to unknown",
			args: args{raw: []string{osvWindowsOnly}, osvID: "GO-2024-8888"},
			want: want{severity: SeverityUnknown},
		},
		{
			name: "an entry that does not exist at all falls back to unknown",
			args: args{raw: []string{osvGO20210113}, osvID: "GO-0000-0000"},
			want: want{severity: SeverityUnknown},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := testDB(t, tt.args.raw...)
			assert.Equal(t, tt.want, want{severity: db.Severity(tt.args.osvID)})
		})
	}
}

func TestMatchReturnsEveryAffectingEntry(t *testing.T) {
	type args struct {
		raw   []string
		event vulncore.ExecEvent
	}
	type want struct {
		osvIDs []string
		hits   int
	}

	parse := execEvent(
		"golang.org/x/text", "0.3.6",
		"golang.org/x/text/language", "golang.org/x/text/language.Parse")

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "two entries affecting the same symbol both report",
			args: args{raw: []string{osvGO20210113, osvSecondTextEntry}, event: parse},
			want: want{osvIDs: []string{"GO-2021-0113", "GO-2022-1059"}, hits: 2},
		},
		{
			name: "one entry reports once",
			args: args{raw: []string{osvGO20210113}, event: parse},
			want: want{osvIDs: []string{"GO-2021-0113"}, hits: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := testDB(t, tt.args.raw...)
			hits, stats := db.Match(tt.args.event)

			ids := osvIDs(hits)
			assert.ElementsMatch(t, tt.want.osvIDs, ids)
			assert.Equal(t, tt.want.hits, stats.Hits)
		})
	}
}

func TestVersionAffected(t *testing.T) {
	type args struct {
		version string
		ranges  []Range
	}
	type want struct {
		affected bool
	}

	twoIntervals := []Range{{Type: "SEMVER", Events: []RangeEvent{
		{Introduced: "0"}, {Fixed: "1.19.6"},
		{Introduced: "1.20.0-0"}, {Fixed: "1.20.1"},
	}}}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "no ranges at all affects nothing",
			args: args{version: "1.0.0"},
			want: want{affected: false},
		},
		{
			name: "introduced 0 with no fix is affected forever",
			args: args{version: "99.0.0",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}}},
			want: want{affected: true},
		},
		{
			name: "below the fix",
			args: args{version: "0.3.6",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "0.3.7"}}}}},
			want: want{affected: true},
		},
		{
			name: "exactly the fixed version is not affected",
			args: args{version: "0.3.7",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "0.3.7"}}}}},
			want: want{affected: false},
		},
		{
			name: "above the fix",
			args: args{version: "0.4.0",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "0.3.7"}}}}},
			want: want{affected: false},
		},
		{
			name: "exactly the introduced version is affected",
			args: args{version: "1.5.0",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.5.0"}, {Fixed: "1.6.0"}}}}},
			want: want{affected: true},
		},
		{
			name: "below a non-zero introduced version",
			args: args{version: "1.4.9",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.5.0"}, {Fixed: "1.6.0"}}}}},
			want: want{affected: false},
		},
		{
			name: "inside the first of two intervals",
			args: args{version: "1.19.5", ranges: twoIntervals},
			want: want{affected: true},
		},
		{
			name: "in the gap between two intervals",
			args: args{version: "1.19.6", ranges: twoIntervals},
			want: want{affected: false},
		},
		{
			name: "inside the second interval",
			args: args{version: "1.20.0", ranges: twoIntervals},
			want: want{affected: true},
		},
		{
			name: "past every interval",
			args: args{version: "1.24.5", ranges: twoIntervals},
			want: want{affected: false},
		},
		{
			name: "prerelease lower bound admits the release",
			args: args{version: "1.20.0",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.20.0-0"}, {Fixed: "1.20.1"}}}}},
			want: want{affected: true},
		},
		{
			name: "several separate ranges, affected by the second",
			args: args{version: "3.0.0", ranges: []Range{
				{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "1.0.0"}}},
				{Type: "SEMVER", Events: []RangeEvent{{Introduced: "3.0.0"}, {Fixed: "3.1.0"}}},
			}},
			want: want{affected: true},
		},
		{
			name: "a non-SEMVER range type is skipped",
			args: args{version: "1.0.0",
				ranges: []Range{{Type: "GIT", Events: []RangeEvent{{Introduced: "0"}}}}},
			want: want{affected: false},
		},
		{
			name: "an empty range type is treated as SEMVER",
			args: args{version: "1.0.0",
				ranges: []Range{{Events: []RangeEvent{{Introduced: "0"}}}}},
			want: want{affected: true},
		},
		{
			name: "a range with no events affects nothing",
			args: args{version: "1.0.0", ranges: []Range{{Type: "SEMVER"}}},
			want: want{affected: false},
		},
		{
			name: "an unparseable version matches nothing",
			args: args{version: "(devel)",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}}},
			want: want{affected: false},
		},
		{
			name: "an empty version matches nothing",
			args: args{version: "",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}}},
			want: want{affected: false},
		},
		{
			name: "a non-numeric version matches nothing",
			args: args{version: "latest",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}}},
			want: want{affected: false},
		},
		{
			name: "a version that still carries its v prefix matches nothing",
			args: args{version: "v1.0.0",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}}},
			want: want{affected: false},
		},
		{
			name: "a pseudo-version is comparable and lands in range",
			args: args{version: "0.0.0-20210107192922-496545a6307b",
				ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "3.0.0"}}}}},
			want: want{affected: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{
				affected: versionAffected(tt.args.version, tt.args.ranges),
			})
		})
	}
}

func TestVersionAffectedIgnoresEventOrder(t *testing.T) {
	ascending := []Range{{Type: "SEMVER", Events: []RangeEvent{
		{Introduced: "1.0.0"}, {Fixed: "1.2.0"},
	}}}
	reversed := []Range{{Type: "SEMVER", Events: []RangeEvent{
		{Fixed: "1.2.0"}, {Introduced: "1.0.0"},
	}}}

	assert.False(t, versionAffected("1.5.0", ascending))
	assert.False(t, versionAffected("1.5.0", reversed))

	assert.True(t, versionAffected("1.1.0", ascending))
	assert.True(t, versionAffected("1.1.0", reversed))

	open := []RangeEvent{{Introduced: "0"}, {Fixed: "1.0.0"}, {Introduced: "2.0.0"}}
	reversedOpen := []RangeEvent{{Introduced: "2.0.0"}, {Fixed: "1.0.0"}, {Introduced: "0"}}
	for _, version := range []string{"0.5.0", "1.0.0", "2.5.0"} {
		assert.Equal(t,
			versionAffected(version, []Range{{Type: "SEMVER", Events: open}}),
			versionAffected(version, []Range{{Type: "SEMVER", Events: reversedOpen}}))
	}

	shuffles := [][]RangeEvent{
		{{Introduced: "0"}, {Fixed: "1.19.6"}, {Introduced: "1.20.0-0"}, {Fixed: "1.20.1"}},
		{{Fixed: "1.20.1"}, {Introduced: "1.20.0-0"}, {Fixed: "1.19.6"}, {Introduced: "0"}},
		{{Introduced: "1.20.0-0"}, {Introduced: "0"}, {Fixed: "1.20.1"}, {Fixed: "1.19.6"}},
	}
	for _, version := range []string{"1.19.5", "1.19.6", "1.20.0", "1.24.5"} {
		want := versionAffected(version, []Range{{Type: "SEMVER", Events: shuffles[0]}})
		for _, events := range shuffles[1:] {
			got := versionAffected(version, []Range{{Type: "SEMVER", Events: events}})
			assert.Equal(t, want, got)
		}
	}
}

func TestAmbiguousRange(t *testing.T) {
	type args struct {
		events []RangeEvent
	}
	type want struct {
		ambiguous bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an introduction and a fix at the same version",
			args: args{events: []RangeEvent{{Introduced: "1.5.0"}, {Fixed: "1.5.0"}}},
			want: want{ambiguous: true},
		},
		{
			name: "the same version written differently still coincides",
			args: args{events: []RangeEvent{{Introduced: "1.5"}, {Fixed: "1.5.0"}}},
			want: want{ambiguous: true},
		},
		{
			name: "an ordinary closed interval is unambiguous",
			args: args{events: []RangeEvent{{Introduced: "1.0.0"}, {Fixed: "1.2.0"}}},
			want: want{ambiguous: false},
		},
		{
			name: "two disjoint intervals are unambiguous",
			args: args{events: []RangeEvent{
				{Introduced: "0"}, {Fixed: "1.19.6"}, {Introduced: "1.20.0-0"}, {Fixed: "1.20.1"},
			}},
			want: want{ambiguous: false},
		},
		{
			name: "the zero sentinel cannot coincide with a fix",
			args: args{events: []RangeEvent{{Introduced: "0"}, {Fixed: "0.0.0"}}},
			want: want{ambiguous: false},
		},
		{
			name: "an open range is unambiguous",
			args: args{events: []RangeEvent{
				{Introduced: "0"}, {Fixed: "1.0.0"}, {Introduced: "2.0.0"},
			}},
			want: want{ambiguous: false},
		},
		{
			name: "no events at all",
			args: args{},
			want: want{ambiguous: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{
				ambiguous: AmbiguousRange(Range{Type: "SEMVER", Events: tt.args.events}),
			})
		})
	}
}

func TestAmbiguousRangesAreNotIndexed(t *testing.T) {
	type args struct {
		ranges []Range
	}
	type want struct {
		ambiguous     []string
		keptRanges    int
		stillAffected bool
	}

	unambiguous := Range{Type: "SEMVER", Events: []RangeEvent{{Introduced: "2.0.0"}, {Fixed: "2.1.0"}}}
	coinciding := Range{Type: "SEMVER", Events: []RangeEvent{{Introduced: "1.5.0"}, {Fixed: "1.5.0"}}}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the ambiguous range is dropped and the sound one is kept",
			args: args{ranges: []Range{coinciding, unambiguous}},
			want: want{ambiguous: []string{"GO-9999-0001"}, keptRanges: 1, stillAffected: true},
		},
		{
			name: "an entry with no ambiguous range is untouched",
			args: args{ranges: []Range{unambiguous}},
			want: want{keptRanges: 1, stillAffected: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := NewDB([]*Entry{{
				ID: "GO-9999-0001",
				Affected: []Affected{{
					Package: struct {
						Name      string `json:"name"`
						Ecosystem string `json:"ecosystem"`
					}{Name: "example.com/mod"},
					Ranges: tt.args.ranges,
				}},
			}}, nil)

			recs := db.Records("example.com/mod")
			require.Len(t, recs, 1)

			assert.Equal(t, tt.want, want{
				ambiguous:     db.Ambiguous(),
				keptRanges:    len(recs[0].Ranges),
				stillAffected: versionAffected("2.0.5", recs[0].Ranges),
			})
		})
	}
}

func TestListAllows(t *testing.T) {
	type args struct {
		allowed []string
		value   string
	}
	type want struct {
		allows bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "no constraint allows anything",
			args: args{allowed: nil, value: "linux"},
			want: want{allows: true},
		},
		{
			name: "empty constraint allows anything",
			args: args{allowed: []string{}, value: "linux"},
			want: want{allows: true},
		},
		{
			name: "value is in the list",
			args: args{allowed: []string{"windows", "linux"}, value: "linux"},
			want: want{allows: true},
		},
		{
			name: "value is not in the list",
			args: args{allowed: []string{"windows"}, value: "linux"},
			want: want{allows: false},
		},
		{
			name: "unknown value cannot be ruled out",
			args: args{allowed: []string{"windows"}, value: ""},
			want: want{allows: true},
		},
		{
			name: "matching is exact, not a prefix",
			args: args{allowed: []string{"linux"}, value: "linux-arm"},
			want: want{allows: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{
				allows: listAllows(tt.args.allowed, tt.args.value),
			})
		})
	}
}

func TestPlatformAffected(t *testing.T) {
	type args struct {
		imp   Import
		event vulncore.ExecEvent
	}
	type want struct {
		affected bool
	}

	linuxAMD64 := vulncore.ExecEvent{GOOS: "linux", GOARCH: "amd64"}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "unconstrained",
			args: args{imp: Import{}, event: linuxAMD64},
			want: want{affected: true},
		},
		{
			name: "both match",
			args: args{
				imp:   Import{GOOS: []string{"linux"}, GOARCH: []string{"amd64"}},
				event: linuxAMD64},
			want: want{affected: true},
		},
		{
			name: "goos matches, goarch does not",
			args: args{
				imp:   Import{GOOS: []string{"linux"}, GOARCH: []string{"s390x"}},
				event: linuxAMD64},
			want: want{affected: false},
		},
		{
			name: "goarch matches, goos does not",
			args: args{
				imp:   Import{GOOS: []string{"windows"}, GOARCH: []string{"amd64"}},
				event: linuxAMD64},
			want: want{affected: false},
		},
		{
			name: "neither matches",
			args: args{
				imp:   Import{GOOS: []string{"windows"}, GOARCH: []string{"386"}},
				event: linuxAMD64},
			want: want{affected: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imp := tt.args.imp
			assert.Equal(t, tt.want, want{
				affected: platformAffected(&imp, tt.args.event),
			})
		})
	}
}
