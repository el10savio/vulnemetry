package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

const (
	dbTextEntry = `{
	  "id": "GO-2021-0113",
	  "affected": [{
	    "package": {"name": "golang.org/x/text", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.7"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "golang.org/x/text/language",
	      "symbols": ["MatchStrings", "MustParse", "Parse"]
	    }]}
	  }]
	}`

	dbYAMLEntry = `{
	  "id": "GO-2020-0036",
	  "affected": [{
	    "package": {"name": "gopkg.in/yaml.v2", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.2.8"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "gopkg.in/yaml.v2", "symbols": ["Decoder.Decode", "Unmarshal"]
	    }]}
	  }]
	}`

	dbFasthttpEntry = `{
	  "id": "GO-2022-0355",
	  "affected": [{
	    "package": {"name": "github.com/valyala/fasthttp", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.34.0"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "github.com/valyala/fasthttp", "symbols": ["Client.DoTimeout"]
	    }]}
	  }]
	}`

	dbYAMLv3Entry = `{
	  "id": "GO-2022-0603",
	  "affected": [{
	    "package": {"name": "gopkg.in/yaml.v3", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.0.0"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "gopkg.in/yaml.v3", "symbols": ["Unmarshal"]
	    }]}
	  }]
	}`

	dbGjsonEntry = `{
	  "id": "GO-2021-0059",
	  "affected": [{
	    "package": {"name": "github.com/tidwall/gjson", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.3"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "github.com/tidwall/gjson", "symbols": ["Result.Get"]
	    }]}
	  }]
	}`

	dbPackageLevelEntry = `{
	  "id": "GO-2022-9999",
	  "affected": [{
	    "package": {"name": "github.com/tidwall/gjson", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.3"}]}],
	    "ecosystem_specific": {"imports": [{"path": "github.com/tidwall/gjson"}]}
	  }]
	}`
)

func testDB(t *testing.T, raw ...string) *osv.DB {
	t.Helper()
	if len(raw) == 0 {
		raw = []string{dbTextEntry, dbYAMLEntry, dbFasthttpEntry, dbYAMLv3Entry}
	}
	entries := make([]*osv.Entry, 0, len(raw))
	for _, r := range raw {
		var e osv.Entry
		require.NoError(t, json.Unmarshal([]byte(r), &e))
		entries = append(entries, &e)
	}
	return osv.NewDB(entries, nil)
}

func checkoutManifest() Manifest {
	return Manifest{
		Service: "checkout",
		Role:    "storefront",
		Executed: []Claim{{
			Module: "golang.org/x/text", Version: "v0.3.6",
			Advisories: []string{"GO-2021-0113"},
			Reason:     "locale negotiation on every order",
		}},
		Dormant: []Claim{{
			Module: "github.com/valyala/fasthttp", Version: "v1.33.0",
			Advisories: []string{"GO-2022-0355"},
			Reason:     "ops webhook, constructed but never fired",
		}},
	}
}

func cartManifest() Manifest {
	return Manifest{
		Service: "cart",
		Role:    "pricing",
		Executed: []Claim{{
			Module: "gopkg.in/yaml.v2", Version: "v2.2.2",
			Advisories: []string{"GO-2020-0036"},
			Reason:     "rules re-parsed on every cart evaluation",
		}},
		Dormant: []Claim{{
			Module: "gopkg.in/yaml.v3", Version: "v3.0.0-2021",
			Advisories: []string{"GO-2022-0603"},
			Reason:     "legacy rules format, never parsed",
		}},
	}
}

func rareManifest() Manifest {
	return Manifest{
		Service: "reporting-rare",
		Role:    "analytics",
		Rare:    true,
		Executed: []Claim{{
			Module: "github.com/tidwall/gjson", Version: "v1.6.3",
			Advisories: []string{"GO-2021-0059"},
			Reason:     "one summary every 90s, far below the sampling floor",
		}},
	}
}

func row(service, osvID, symbol string) hit {
	return hit{
		Service:   service,
		Replica:   "pod-1",
		OSVID:     osvID,
		Symbol:    symbol,
		Package:   "golang.org/x/text/language",
		Module:    "golang.org/x/text",
		Version:   "0.3.6",
		Severity:  "HIGH",
		MatchKind: vulncore.MatchSymbol,
		Samples:   12,
	}
}

func textRow() hit {
	return row("checkout", "GO-2021-0113", "golang.org/x/text/language.Parse")
}

func yamlRow() hit {
	h := row("cart", "GO-2020-0036", "gopkg.in/yaml.v2.Unmarshal")
	h.Package, h.Module, h.Version = "gopkg.in/yaml.v2", "gopkg.in/yaml.v2", "2.2.2"
	return h
}

type checkArgs struct {
	manifests []Manifest
	rows      []hit
	raw       []string
}

type checkWant struct {
	status         status
	id             string
	detailContains string
	detailLines    int
}

func observe(r checkResult, want checkWant) checkWant {
	got := checkWant{status: r.Status, id: r.ID}
	if want.detailContains != "" && strings.Contains(joinDetail(r), want.detailContains) {
		got.detailContains = want.detailContains
	}
	if want.detailLines != 0 {
		got.detailLines = len(r.Detail)
	}
	return got
}

func TestCheckPrecondition(t *testing.T) {
	tests := []struct {
		name string
		args checkArgs
		want checkWant
	}{
		{
			name: "a run that produced rows against a supporting database",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest(), cartManifest()},
				rows:      []hit{textRow(), yamlRow()},
			},
			want: checkWant{status: statusPass, id: "0"},
		},
		{
			name: "an empty table fails rather than passing vacuously",
			args: checkArgs{manifests: []Manifest{checkoutManifest()}, rows: nil},
			want: checkWant{
				status: statusFail, id: "0",
				detailContains: "no rows reached Prometheus",
			},
		},
		{
			name: "an advisory missing from the database fails loudly",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows:      []hit{textRow()},
				raw:       []string{dbTextEntry},
			},
			want: checkWant{status: statusFail, id: "0", detailContains: "is not in the database"},
		},
		{
			name: "an advisory that stopped being symbol-level fails loudly",
			args: checkArgs{
				manifests: []Manifest{{
					Service:  "reporting",
					Executed: []Claim{{Module: "github.com/tidwall/gjson", Advisories: []string{"GO-2022-9999"}}},
				}},
				rows: []hit{textRow()},
				raw:  []string{dbPackageLevelEntry},
			},
			want: checkWant{status: statusFail, id: "0", detailContains: "no longer symbol-level"},
		},
		{
			name: "a missing dormant advisory fails loudly",
			args: checkArgs{
				manifests: []Manifest{cartManifest()},
				rows:      []hit{yamlRow()},
				raw:       []string{dbYAMLEntry},
			},
			want: checkWant{status: statusFail, id: "0", detailContains: "GO-2022-0603"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkPrecondition(tt.args.manifests, tt.args.rows, testDB(t, tt.args.raw...))
			assert.Equal(t, tt.want, observe(got, tt.want))
		})
	}
}

func TestCheckAll(t *testing.T) {
	type want struct {
		ids       []string
		anyFailed bool
	}

	tests := []struct {
		name string
		args checkArgs
		want want
	}{
		{
			name: "a failed precondition stops the run after check 0",
			args: checkArgs{manifests: []Manifest{checkoutManifest()}, rows: nil},
			want: want{ids: []string{"0"}, anyFailed: true},
		},
		{
			name: "a healthy run reaches every check",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest(), cartManifest(), rareManifest()},
				rows:      []hit{textRow(), yamlRow()},
				raw: []string{
					dbTextEntry, dbYAMLEntry, dbFasthttpEntry, dbYAMLv3Entry, dbGjsonEntry,
				},
			},
			want: want{ids: []string{"0", "1", "2", "3", "4", "5", "6", "7"}, anyFailed: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := checkAll(tt.args.manifests, tt.args.rows, testDB(t, tt.args.raw...))

			var got want
			for _, r := range results {
				got.ids = append(got.ids, r.ID)
				if r.Status == statusFail {
					got.anyFailed = true
					t.Logf("check %s (%s) failed: %v", r.ID, r.Name, r.Detail)
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCheckExecutedAreReported(t *testing.T) {
	tests := []struct {
		name string
		args checkArgs
		want checkWant
	}{
		{
			name: "declared advisories all appeared",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest(), cartManifest()},
				rows:      []hit{textRow(), yamlRow()},
			},
			want: checkWant{status: statusPass, id: "1"},
		},
		{
			name: "a declared advisory that never appeared fails",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest(), cartManifest()},
				rows:      []hit{textRow()},
			},
			want: checkWant{
				status: statusFail, id: "1",
				detailContains: "cart executes the code behind GO-2020-0036 continuously",
			},
		},
		{
			name: "rows are matched to a service by prefix",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows: []hit{
					row("checkout", "GO-2021-0113", "golang.org/x/text/language.Parse"),
				},
			},
			want: checkWant{status: statusPass, id: "1"},
		},
		{
			name: "a rare program is excluded from the assertion",
			args: checkArgs{manifests: []Manifest{rareManifest()}, rows: []hit{textRow()}},
			want: checkWant{status: statusPass, id: "1"},
		},
		{
			name: "an advisory reported only under another service fails",
			args: checkArgs{
				manifests: []Manifest{cartManifest()},
				rows:      []hit{row("checkout", "GO-2020-0036", "gopkg.in/yaml.v2.Unmarshal")},
			},
			want: checkWant{
				status: statusFail, id: "1",
				detailContains: "cart executes the code behind GO-2020-0036",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkExecutedAreReported(tt.args.manifests, tt.args.rows)
			assert.Equal(t, tt.want, observe(got, tt.want))
		})
	}
}

func TestCheckDormantAreAbsent(t *testing.T) {
	fiftyIdenticalViolations := func() []hit {
		rows := []hit{textRow()}
		for i := 0; i < 50; i++ {
			rows = append(rows, row("checkout", "GO-2022-0355",
				"github.com/valyala/fasthttp.Client.DoTimeout"))
		}
		return rows
	}

	tests := []struct {
		name string
		args checkArgs
		want checkWant
	}{
		{
			name: "dormant advisories produced nothing",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest(), cartManifest()},
				rows:      []hit{textRow(), yamlRow()},
			},
			want: checkWant{status: statusPass, id: "2"},
		},
		{
			name: "a dormant advisory that produced a row fails",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows: []hit{
					textRow(),
					row("checkout", "GO-2022-0355", "github.com/valyala/fasthttp.Client.DoTimeout"),
				},
			},
			want: checkWant{
				status: statusFail, id: "2",
				detailContains: "GO-2022-0355 was reported executing",
			},
		},
		{
			name: "a dormant advisory reported by a DIFFERENT service still fails",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest(), cartManifest()},
				rows: []hit{
					textRow(),
					row("cart", "GO-2022-0355", "github.com/valyala/fasthttp.Client.DoTimeout"),
				},
			},
			want: checkWant{status: statusFail, id: "2", detailContains: "GO-2022-0355"},
		},
		{
			name: "no dormant advisories declared fails as vacuous",
			args: checkArgs{
				manifests: []Manifest{{Service: "svc", Executed: []Claim{{Advisories: []string{"GO-X"}}}}},
				rows:      []hit{textRow()},
			},
			want: checkWant{status: statusFail, id: "2", detailContains: "proves nothing"},
		},
		{
			name: "no manifests at all fails as vacuous",
			args: checkArgs{manifests: nil, rows: []hit{textRow()}},
			want: checkWant{status: statusFail, id: "2", detailContains: "proves nothing"},
		},
		{
			name: "fifty identical violations collapse into one line",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows:      fiftyIdenticalViolations(),
			},
			want: checkWant{status: statusFail, id: "2", detailLines: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkDormantAreAbsent(tt.args.manifests, tt.args.rows)
			assert.Equal(t, tt.want, observe(got, tt.want))
		})
	}
}

func TestCheckAttribution(t *testing.T) {
	tests := []struct {
		name string
		args checkArgs
		want checkWant
	}{
		{
			name: "every advisory appeared only under its own service",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest(), cartManifest()},
				rows:      []hit{textRow(), yamlRow()},
			},
			want: checkWant{status: statusPass, id: "3"},
		},
		{
			name: "an unexpected attribution is INFO, not FAIL",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows:      []hit{row("cart", "GO-2021-0113", "golang.org/x/text/language.Parse")},
			},
			want: checkWant{status: statusInfo, id: "3"},
		},
		{
			name: "an advisory nobody declared is ignored",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows:      []hit{row("anything", "GO-NOBODY-DECLARED", "a.B")},
			},
			want: checkWant{status: statusPass, id: "3"},
		},
		{
			name: "a replica of the owning service is not a stray",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows: []hit{
					inst(row("checkout", "GO-2021-0113", "golang.org/x/text/language.Parse"), "zzz999"),
				},
			},
			want: checkWant{status: statusPass, id: "3"},
		},
		{
			name: "a different service sharing a prefix IS a stray",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows: []hit{
					row("checkout-service", "GO-2021-0113", "golang.org/x/text/language.Parse"),
				},
			},
			want: checkWant{status: statusInfo, id: "3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkAttribution(tt.args.manifests, tt.args.rows)

			assert.Equal(t, tt.want, observe(got, tt.want))
			assert.NotEqual(t, statusFail, got.Status)
		})
	}
}

func TestCheckSelfContained(t *testing.T) {
	mutated := func(edit func(h *hit)) hit {
		h := textRow()
		edit(&h)
		return h
	}

	tests := []struct {
		name string
		args checkArgs
		want checkWant
	}{
		{
			name: "a complete row",
			args: checkArgs{rows: []hit{textRow()}},
			want: checkWant{status: statusPass, id: "4"},
		},
		{
			name: "no service means nobody knows where it ran",
			args: checkArgs{rows: []hit{mutated(func(h *hit) { h.Service = "" })}},
			want: checkWant{status: statusFail, id: "4"},
		},
		{
			name: "no module means the finding cannot be looked up",
			args: checkArgs{rows: []hit{mutated(func(h *hit) { h.Module = "" })}},
			want: checkWant{status: statusFail, id: "4"},
		},
		{
			name: "no version means nothing to compare against a range",
			args: checkArgs{rows: []hit{mutated(func(h *hit) { h.Version = "" })}},
			want: checkWant{status: statusFail, id: "4"},
		},
		{
			name: "no symbol means nothing to act on",
			args: checkArgs{rows: []hit{mutated(func(h *hit) { h.Symbol = "" })}},
			want: checkWant{status: statusFail, id: "4"},
		},
		{
			name: "a devel version means resolution gave up",
			args: checkArgs{rows: []hit{mutated(func(h *hit) { h.Version = "(devel)" })}},
			want: checkWant{status: statusFail, id: "4", detailContains: "(devel)"},
		},
		{
			name: "an unknown version means resolution gave up",
			args: checkArgs{rows: []hit{mutated(func(h *hit) { h.Version = "unknown" })}},
			want: checkWant{status: statusFail, id: "4", detailContains: "unknown"},
		},
		{
			name: "zero sample weight",
			args: checkArgs{rows: []hit{mutated(func(h *hit) { h.Samples = 0 })}},
			want: checkWant{status: statusFail, id: "4", detailContains: "zero sample weight"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkSelfContained(tt.args.rows)
			assert.Equal(t, tt.want, observe(got, tt.want))
		})
	}
}

func TestCheckSymbolsAreDeclared(t *testing.T) {
	packageLevelRow := func() hit {
		h := textRow()
		h.MatchKind = vulncore.MatchPackage
		h.Symbol = "golang.org/x/text/language.anything"
		return h
	}

	tests := []struct {
		name string
		args checkArgs
		want checkWant
	}{
		{
			name: "every symbol-level row uses a declared symbol",
			args: checkArgs{rows: []hit{textRow(), yamlRow()}},
			want: checkWant{status: statusPass, id: "5"},
		},
		{
			name: "a symbol the advisory does not name fails",
			args: checkArgs{rows: []hit{
				row("checkout", "GO-2021-0113", "golang.org/x/text/language.parseTag"),
			}},
			want: checkWant{
				status: statusFail, id: "5",
				detailContains: "not in that advisory's declared symbol set",
			},
		},
		{
			name: "an advisory this check's copy does not have is skipped",
			args: checkArgs{rows: []hit{
				row("checkout", "GO-2026-BRANDNEW", "example.com/new.Thing"),
			}},
			want: checkWant{
				status: statusInfo, id: "5",
				detailContains: "no symbol-level rows to check",
			},
		},
		{
			name: "package-level rows are not checked",
			args: checkArgs{rows: []hit{packageLevelRow()}},
			want: checkWant{status: statusInfo, id: "5"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkSymbolsAreDeclared(tt.args.rows, testDB(t, tt.args.raw...))
			assert.Equal(t, tt.want, observe(got, tt.want))
		})
	}
}

func TestCheckMatchKind(t *testing.T) {
	packageKindRow := func() hit {
		h := textRow()
		h.MatchKind = vulncore.MatchPackage
		return h
	}

	tests := []struct {
		name string
		args checkArgs
		want checkWant
	}{
		{
			name: "symbol-level advisories produced symbol-level matches",
			args: checkArgs{manifests: []Manifest{checkoutManifest()}, rows: []hit{textRow()}},
			want: checkWant{status: statusPass, id: "6"},
		},
		{
			name: "a degraded match kind fails",
			args: checkArgs{manifests: []Manifest{checkoutManifest()}, rows: []hit{packageKindRow()}},
			want: checkWant{
				status: statusFail, id: "6",
				detailContains: `matched as "package"`,
			},
		},
		{
			name: "rare programs are excluded",
			args: checkArgs{manifests: []Manifest{rareManifest()}, rows: []hit{packageKindRow()}},
			want: checkWant{status: statusInfo, id: "6"},
		},
		{
			name: "nothing to check reports INFO",
			args: checkArgs{
				manifests: []Manifest{checkoutManifest()},
				rows:      []hit{row("other-x1", "GO-UNRELATED", "a.B")},
			},
			want: checkWant{
				status: statusInfo, id: "6",
				detailContains: "no rows for symbol-level declared advisories",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkMatchKind(tt.args.manifests, tt.args.rows, testDB(t, tt.args.raw...))
			assert.Equal(t, tt.want, observe(got, tt.want))
		})
	}
}

func TestCheckRare(t *testing.T) {
	tests := []struct {
		name string
		args checkArgs
		want checkWant
	}{
		{
			name: "a rare program that produced nothing",
			args: checkArgs{manifests: []Manifest{rareManifest()}, rows: []hit{textRow()}},
			want: checkWant{
				status: statusInfo, id: "7",
				detailContains: "NOT evidence it is safe",
			},
		},
		{
			name: "a rare program whose rare path was caught",
			args: checkArgs{
				manifests: []Manifest{rareManifest()},
				rows: []hit{
					row("reporting-rare", "GO-2021-0059", "github.com/tidwall/gjson.Result.Get"),
				},
			},
			want: checkWant{status: statusInfo, id: "7", detailContains: "which is allowed"},
		},
		{
			name: "no program declared itself rare",
			args: checkArgs{manifests: []Manifest{checkoutManifest()}, rows: []hit{textRow()}},
			want: checkWant{
				status: statusInfo, id: "7",
				detailContains: "no program declared itself rare",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkRare(tt.args.manifests, tt.args.rows)

			assert.Equal(t, tt.want, observe(got, tt.want))
			assert.Equal(t, statusInfo, got.Status)
		})
	}
}

func TestSymbolsFor(t *testing.T) {
	type args struct {
		module string
		osvID  string
	}
	type want struct {
		symbols     []string
		nilSet      bool
		symbolLevel bool
	}

	db := testDB(t, dbTextEntry, dbPackageLevelEntry)

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a symbol-level advisory",
			args: args{module: "golang.org/x/text", osvID: "GO-2021-0113"},
			want: want{symbolLevel: true, symbols: []string{
				"golang.org/x/text/language.MatchStrings",
				"golang.org/x/text/language.MustParse",
				"golang.org/x/text/language.Parse",
			}},
		},
		{
			name: "a package-level advisory is found but not symbol-level",
			args: args{module: "github.com/tidwall/gjson", osvID: "GO-2022-9999"},
			want: want{symbolLevel: false, symbols: []string{}},
		},
		{
			name: "an advisory not in this module",
			args: args{module: "golang.org/x/text", osvID: "GO-2020-0036"},
			want: want{nilSet: true},
		},
		{
			name: "a module with no advisories at all",
			args: args{module: "example.com/clean", osvID: "GO-2021-0113"},
			want: want{nilSet: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			syms, symbolLevel := symbolsFor(db, tt.args.module, tt.args.osvID)

			got := want{nilSet: syms == nil, symbolLevel: symbolLevel}
			if syms != nil {
				got.symbols = sortedKeys(syms)
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRowsForService(t *testing.T) {
	type args struct {
		rows    []hit
		service string
	}
	type want struct {
		osvIDs []string
	}

	rows := []hit{
		inst(row("checkout", "GO-1", "a.B"), "pod-a"),
		inst(row("cart", "GO-2", "a.B"), "pod-b"),
		inst(row("checkout", "GO-3", "a.B"), "pod-c"),
		inst(row("checkout-service", "GO-4", "a.B"), "pod-d"),
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "one service, one replica",
			args: args{rows: rows, service: "cart"},
			want: want{osvIDs: []string{"GO-2"}},
		},
		{
			name: "every replica of a service, and nothing else",
			args: args{rows: rows, service: "checkout"},
			want: want{osvIDs: []string{"GO-1", "GO-3"}},
		},
		{
			name: "a service that merely shares a prefix is a different service",
			args: args{rows: rows, service: "checkout-service"},
			want: want{osvIDs: []string{"GO-4"}},
		},
		{
			name: "a service with no rows",
			args: args{rows: rows, service: "reporting"},
			want: want{osvIDs: nil},
		},
		{
			name: "the empty service matches nothing, rather than everything",
			args: args{rows: rows, service: ""},
			want: want{osvIDs: nil},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got want
			for _, h := range rowsForService(tt.args.rows, tt.args.service) {
				got.osvIDs = append(got.osvIDs, h.OSVID)
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func inst(h hit, replica string) hit {
	h.Replica = replica
	return h
}

func joinDetail(r checkResult) string {
	out := ""
	for _, d := range r.Detail {
		out += d + "\n"
	}
	return out
}
