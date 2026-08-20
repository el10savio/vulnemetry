package osv

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

func recordFor(osvID string, imports ...Import) Record {
	return Record{
		OSVID:    osvID,
		Severity: "HIGH",
		Module:   "example.com/mod",
		Ranges:   []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}}}},
		Imports:  imports,
	}
}

func matchEvent() vulncore.ExecEvent {
	return vulncore.ExecEvent{
		Service: "svc-1",
		Module:  "example.com/mod",
		Version: "1.0.0",
		Package: "example.com/mod/pkg",
		Symbol:  "example.com/mod/pkg.Vulnerable",
		GOOS:    "linux", GOARCH: "amd64",
	}
}

func TestMatchRecordsBranches(t *testing.T) {
	type args struct {
		event   vulncore.ExecEvent
		records []Record
	}
	type want struct {
		osvIDs     []string
		kind       string
		severity   string
		symbolMiss int
		hits       int
	}

	unknownPlatform := matchEvent()
	unknownPlatform.GOOS, unknownPlatform.GOARCH = "", ""

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "no records at all",
			args: args{event: matchEvent(), records: nil},
			want: want{},
		},
		{
			name: "version outside every affected range",
			args: args{event: matchEvent(), records: []Record{{
				OSVID:  "GO-TEST-0001",
				Module: "example.com/mod",
				Ranges: []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "0.9.0"}}}},
				Imports: []Import{{
					Path: "example.com/mod/pkg", Symbols: []string{"example.com/mod/pkg.Vulnerable"},
				}},
			}}},
			want: want{},
		},
		{
			name: "entry with no imports is a whole-module package match",
			args: args{event: matchEvent(), records: []Record{recordFor("GO-TEST-0002")}},
			want: want{osvIDs: []string{"GO-TEST-0002"}, kind: vulncore.MatchPackage, severity: "HIGH", hits: 1},
		},
		{
			name: "import with an empty symbol list is a package match",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0003", Import{Path: "example.com/mod/pkg"}),
			}},
			want: want{osvIDs: []string{"GO-TEST-0003"}, kind: vulncore.MatchPackage, severity: "HIGH", hits: 1},
		},
		{
			name: "symbol named in the affected set",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0004", Import{
					Path:    "example.com/mod/pkg",
					Symbols: []string{"Other", "Vulnerable", "Another"},
				}),
			}},
			want: want{osvIDs: []string{"GO-TEST-0004"}, kind: vulncore.MatchSymbol, severity: "HIGH", hits: 1},
		},
		{
			name: "affected package, symbol not in the set, counts a symbol miss",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0005", Import{
					Path: "example.com/mod/pkg", Symbols: []string{"SomethingElse"},
				}),
			}},
			want: want{symbolMiss: 1},
		},
		{
			name: "affected package is not the executing one",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0006", Import{
					Path: "example.com/mod/other", Symbols: []string{"Vulnerable"},
				}),
			}},
			want: want{},
		},
		{
			name: "platform constraint excludes the event",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0007", Import{
					Path: "example.com/mod/pkg", GOOS: []string{"windows"},
					Symbols: []string{"Vulnerable"},
				}),
			}},
			want: want{},
		},
		{
			name: "goarch constraint excludes the event",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0008", Import{
					Path: "example.com/mod/pkg", GOARCH: []string{"s390x"},
					Symbols: []string{"Vulnerable"},
				}),
			}},
			want: want{},
		},
		{
			name: "platform constraint that the event satisfies",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0009", Import{
					Path: "example.com/mod/pkg", GOOS: []string{"linux", "darwin"},
					GOARCH: []string{"amd64"}, Symbols: []string{"Vulnerable"},
				}),
			}},
			want: want{osvIDs: []string{"GO-TEST-0009"}, kind: vulncore.MatchSymbol, severity: "HIGH", hits: 1},
		},
		{
			name: "unknown platform on the event cannot rule an entry out",
			args: args{event: unknownPlatform, records: []Record{
				recordFor("GO-TEST-0010", Import{
					Path: "example.com/mod/pkg", GOOS: []string{"windows"},
					Symbols: []string{"Vulnerable"},
				}),
			}},
			want: want{osvIDs: []string{"GO-TEST-0010"}, kind: vulncore.MatchSymbol, severity: "HIGH", hits: 1},
		},
		{
			name: "several imports, one of which is the executing package",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0011",
					Import{Path: "example.com/mod/other", Symbols: []string{"Vulnerable"}},
					Import{Path: "example.com/mod/pkg", Symbols: []string{"Vulnerable"}},
					Import{Path: "example.com/mod/third", Symbols: []string{"Vulnerable"}}),
			}},
			want: want{osvIDs: []string{"GO-TEST-0011"}, kind: vulncore.MatchSymbol, severity: "HIGH", hits: 1},
		},
		{
			name: "a hit and a symbol miss in the same batch of records",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0012", Import{
					Path: "example.com/mod/pkg", Symbols: []string{"Vulnerable"}}),
				recordFor("GO-TEST-0013", Import{
					Path: "example.com/mod/pkg", Symbols: []string{"SomethingElse"}}),
			}},
			want: want{
				osvIDs: []string{"GO-TEST-0012"}, kind: vulncore.MatchSymbol, severity: "HIGH",
				symbolMiss: 1, hits: 1,
			},
		},
		{
			name: "a package-level import suppresses the symbol miss",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0014",
					Import{Path: "example.com/mod/pkg", Symbols: []string{"SomethingElse"}},
					Import{Path: "example.com/mod/pkg"}),
			}},
			want: want{osvIDs: []string{"GO-TEST-0014"}, kind: vulncore.MatchPackage, severity: "HIGH", hits: 1},
		},
		{
			name: "a symbol listed twice still emits exactly one match",
			args: args{event: matchEvent(), records: []Record{
				recordFor("GO-TEST-0015", Import{
					Path: "example.com/mod/pkg", Symbols: []string{"Vulnerable", "Vulnerable"}}),
			}},
			want: want{osvIDs: []string{"GO-TEST-0015"}, kind: vulncore.MatchSymbol, severity: "HIGH", hits: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, stats := MatchRecords(tt.args.event, tt.args.records)

			got := want{
				osvIDs:     osvIDs(matches),
				symbolMiss: stats.ModuleHitSymbolMiss,
				hits:       stats.Hits,
			}
			if len(matches) > 0 {
				got.kind, got.severity = matches[0].MatchKind, matches[0].Severity
			}

			assert.Equal(t, tt.want, got)
			assert.Equal(t, len(matches), stats.Hits)
		})
	}
}

func TestDBRecordsFor(t *testing.T) {
	type args struct {
		raw     []string
		modules []string
	}
	type want struct {
		modules []string
		err     string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an unaffected module is omitted from the result entirely",
			args: args{
				raw:     []string{osvGO20210113},
				modules: []string{"golang.org/x/text", "github.com/nowhere/absent"}},
			want: want{modules: []string{"golang.org/x/text"}},
		},
		{
			name: "no modules asked about yields nothing",
			args: args{raw: []string{osvGO20210113}, modules: nil},
			want: want{},
		},
		{
			name: "nothing affected yields nothing",
			args: args{raw: []string{osvGO20210113}, modules: []string{"github.com/nowhere/absent"}},
			want: want{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := testDB(t, tt.args.raw...)

			records, err := db.RecordsFor(context.Background(), tt.args.modules)
			require.NoError(t, err)

			var got want
			for module := range records {
				got.modules = append(got.modules, module)
			}
			if err != nil {
				got.err = err.Error()
			}

			assert.ElementsMatch(t, tt.want.modules, got.modules)
			assert.Equal(t, tt.want.err, got.err)
		})
	}
}
