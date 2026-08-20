//go:build integration

package pgsource

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/detect"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

func dsn() string {
	if v := os.Getenv("PG_DSN"); v != "" {
		return v
	}
	return "postgres://vulnemetry:vulnemetry@localhost:5432/vulndb?sslmode=disable"
}

const (
	fixtureSymbolLevel = `{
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

	fixtureTwoPackages = `{
	  "id": "GO-2020-0036",
	  "aliases": ["CVE-2019-11254", "GHSA-wxc4-f4m6-wwqv"],
	  "summary": "Excessive resource consumption in gopkg.in/yaml.v2",
	  "affected": [
	    {
	      "package": {"name": "gopkg.in/yaml.v2", "ecosystem": "Go"},
	      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.2.8"}]}],
	      "ecosystem_specific": {"imports": [{
	        "path": "gopkg.in/yaml.v2",
	        "symbols": ["Decoder.Decode", "Unmarshal", "yaml_parser_fetch_more_tokens"]
	      }]}
	    },
	    {
	      "package": {"name": "github.com/go-yaml/yaml", "ecosystem": "Go"},
	      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.2.8"}]}],
	      "ecosystem_specific": {"imports": [{
	        "path": "github.com/go-yaml/yaml",
	        "symbols": ["Decoder.Decode", "Unmarshal"]
	      }]}
	    }
	  ]
	}`

	fixtureTwoRanges = `{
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

	fixturePlatformAndPackageLevel = `{
	  "id": "GO-2022-0957",
	  "summary": "Package-level entry with a platform constraint",
	  "affected": [{
	    "package": {"name": "github.com/tidwall/gjson", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.3"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "github.com/tidwall/gjson", "goos": ["windows"], "goarch": ["amd64"]
	    }]}
	  }]
	}`
)

func loadFixture(t *testing.T) ([]*osv.Entry, map[string]string) {
	t.Helper()

	raw := []string{fixtureSymbolLevel, fixtureTwoPackages, fixtureTwoRanges, fixturePlatformAndPackageLevel}
	entries := make([]*osv.Entry, 0, len(raw))
	for _, r := range raw {
		var e osv.Entry
		require.NoError(t, json.Unmarshal([]byte(r), &e))
		entries = append(entries, &e)
	}
	return entries, map[string]string{
		"GO-2021-0113": "HIGH",
		"GO-2023-1571": "MODERATE",
	}
}

func newTestStore(t *testing.T) (*Store, []*osv.Entry, map[string]string) {
	t.Helper()
	ctx := context.Background()

	pool, err := Connect(ctx, dsn())
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	require.NoError(t, Migrate(ctx, pool))

	entries, severity := loadFixture(t)
	store := New(pool)
	n, err := store.Populate(ctx, entries, severity, "test")
	require.NoError(t, err)
	require.NotZero(t, n)
	return store, entries, severity
}

func affectedModules(entries []*osv.Entry) []string {
	modules := map[string]struct{}{}
	for _, e := range entries {
		if e.Withdrawn != nil {
			continue
		}
		for _, a := range e.Affected {
			modules[a.Package.Name] = struct{}{}
		}
	}

	all := make([]string, 0, len(modules))
	for m := range modules {
		all = append(all, m)
	}
	sort.Strings(all)
	return all
}

func TestPostgresAndMemoryAgree(t *testing.T) {
	type args struct{}
	type want struct {
		modulesCompared   int
		moduleCountsAgree bool
		recordCountsAgree bool
		everyRecordAgrees bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "every module returns identical records from both sources",
			args: args{},
			want: want{
				modulesCompared:   5,
				moduleCountsAgree: true,
				recordCountsAgree: true,
				everyRecordAgrees: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			store, entries, severity := newTestStore(t)
			mem := osv.NewDB(entries, severity)

			all := affectedModules(entries)

			pgRecords, err := store.RecordsFor(ctx, all)
			require.NoError(t, err)
			memRecords, err := mem.RecordsFor(ctx, all)
			require.NoError(t, err)

			got := want{
				modulesCompared:   len(all),
				moduleCountsAgree: len(pgRecords) == len(memRecords),
				recordCountsAgree: true,
				everyRecordAgrees: true,
			}

			for _, mod := range all {
				pg, mm := normalize(pgRecords[mod]), normalize(memRecords[mod])
				if len(pg) != len(mm) {
					got.recordCountsAgree = false
					got.everyRecordAgrees = false
					continue
				}
				for i := range pg {
					if describe(pg[i]) != describe(mm[i]) {
						got.everyRecordAgrees = false
						t.Logf("module %s record %d differs:\n  pg:  %s\n  mem: %s",
							mod, i, describe(pg[i]), describe(mm[i]))
					}
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPostgresAndMemoryMatchIdentically(t *testing.T) {
	type args struct {
		events []vulncore.ExecEvent
	}
	type want struct {
		eventsCompared  int
		findingsAgree   bool
		symbolMissAgree bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the same events produce the same findings from both sources",
			args: args{events: []vulncore.ExecEvent{
				mkEvent("golang.org/x/text", "0.3.6", "golang.org/x/text/language", "golang.org/x/text/language.Parse"),
				mkEvent("gopkg.in/yaml.v2", "2.2.2", "gopkg.in/yaml.v2", "gopkg.in/yaml.v2.Unmarshal"),
				mkEvent("gopkg.in/yaml.v2", "2.2.2", "gopkg.in/yaml.v2", "gopkg.in/yaml.v2.decoder.unmarshal"),
				mkEvent("github.com/tidwall/gjson", "1.6.3", "github.com/tidwall/gjson", "github.com/tidwall/gjson.Result.Get"),
				mkEvent("golang.org/x/text", "0.3.8", "golang.org/x/text/language", "golang.org/x/text/language.Parse"),
				mkEvent("golang.org/x/text", "0.3.6", "golang.org/x/text/language", "golang.org/x/text/language.Compose"),
				mkEvent(vulncore.StdlibModule, "1.19.5", "net/http", "net/http.Transport.RoundTrip"),
				mkEvent("github.com/nowhere/absent", "1.0.0", "github.com/nowhere/absent", "github.com/nowhere/absent.Do"),
			}},
			want: want{eventsCompared: 8, findingsAgree: true, symbolMissAgree: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			store, entries, severity := newTestStore(t)
			mem := osv.NewDB(entries, severity)

			modules := detect.DistinctModules(tt.args.events)

			pgAll, err := store.RecordsFor(ctx, modules)
			require.NoError(t, err)
			memAll, err := mem.RecordsFor(ctx, modules)
			require.NoError(t, err)

			got := want{
				eventsCompared:  len(tt.args.events),
				findingsAgree:   true,
				symbolMissAgree: true,
			}

			for _, ev := range tt.args.events {
				pgHits, pgStats := osv.MatchRecords(ev, pgAll[ev.Module])
				memHits, memStats := osv.MatchRecords(ev, memAll[ev.Module])

				if !assert.ObjectsAreEqual(ids(memHits), ids(pgHits)) {
					got.findingsAgree = false
					t.Logf("%s: pg=%v mem=%v", ev.Symbol, ids(pgHits), ids(memHits))
				}
				if pgStats.ModuleHitSymbolMiss != memStats.ModuleHitSymbolMiss {
					got.symbolMissAgree = false
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPopulateIsIdempotent(t *testing.T) {
	type args struct {
		module    string
		populates int
	}
	type want struct {
		countUnchanged   bool
		recordsUnchanged bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a second populate leaves the source returning the same thing",
			args: args{module: "golang.org/x/text", populates: 1},
			want: want{countUnchanged: true, recordsUnchanged: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			store, entries, severity := newTestStore(t)

			before, err := store.RecordsFor(ctx, []string{tt.args.module})
			require.NoError(t, err)

			for i := 0; i < tt.args.populates; i++ {
				_, err = store.Populate(ctx, entries, severity, "test")
				require.NoError(t, err)
			}

			after, err := store.RecordsFor(ctx, []string{tt.args.module})
			require.NoError(t, err)

			assert.Equal(t, tt.want, want{
				countUnchanged: len(after[tt.args.module]) == len(before[tt.args.module]),
				recordsUnchanged: assert.ObjectsAreEqual(
					normalize(before[tt.args.module]), normalize(after[tt.args.module])),
			})
		})
	}
}

func mkEvent(module, version, pkg, symbol string) vulncore.ExecEvent {
	return vulncore.ExecEvent{
		Service: "difftest", Module: module, Version: version,
		Package: pkg, Symbol: symbol, Samples: 1,
		GOOS: "linux", GOARCH: "amd64",
	}
}

func normalize(recs []osv.Record) []osv.Record {
	out := make([]osv.Record, len(recs))
	copy(out, recs)
	sort.Slice(out, func(i, j int) bool {
		if out[i].OSVID != out[j].OSVID {
			return out[i].OSVID < out[j].OSVID
		}
		return describe(out[i]) < describe(out[j])
	})
	return out
}

func describe(r osv.Record) string {
	s := r.OSVID + "|" + r.Module + "|" + r.Severity + "|ranges:"
	for _, rg := range r.Ranges {
		s += "["
		for _, e := range rg.Events {
			s += "i=" + e.Introduced + ",f=" + e.Fixed + ";"
		}
		s += "]"
	}
	s += "|imports:"
	imps := make([]string, 0, len(r.Imports))
	for _, im := range r.Imports {
		syms := append([]string(nil), im.Symbols...)
		sort.Strings(syms)
		goos := append([]string(nil), im.GOOS...)
		sort.Strings(goos)
		arch := append([]string(nil), im.GOARCH...)
		sort.Strings(arch)
		e := im.Path + "{"
		for _, x := range syms {
			e += x + ","
		}
		e += "}goos{"
		for _, x := range goos {
			e += x + ","
		}
		e += "}arch{"
		for _, x := range arch {
			e += x + ","
		}
		imps = append(imps, e+"}")
	}
	sort.Strings(imps)
	for _, e := range imps {
		s += e + " "
	}
	return s
}

func ids(ms []osv.Match) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.OSVID + "/" + m.MatchKind + "/" + m.Severity
	}
	sort.Strings(out)
	return out
}
