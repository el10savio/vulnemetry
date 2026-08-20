package osv

// The lookup format and the one implementation of the match. Both backends feed
// this same function, so in-memory and Postgres cannot drift apart on what counts
// as a match

//go:generate go tool mockgen -source=source.go -destination=mock_source_test.go -package=osv -self_package=github.com/el10savio/vulnemetry/vulnmatch/osv

import (
	"context"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulncore/symbol"
)

type Record struct {
	OSVID    string
	Severity string
	Module   string
	Ranges   []Range
	Imports  []Import
}

type Source interface {
	RecordsFor(ctx context.Context, modules []string) (map[string][]Record, error)

	Entries(ctx context.Context) (int, error)
}

func MatchRecords(ev vulncore.ExecEvent, recs []Record) ([]Match, MatchStats) {
	var (
		out        []Match
		stats      MatchStats
		symbolMiss bool
	)

	for i := range recs {
		rec := &recs[i]
		if !versionAffected(ev.Version, rec.Ranges) {
			continue
		}

		out, symbolMiss = matchRecord(out, ev, rec)
		if symbolMiss {
			stats.ModuleHitSymbolMiss++
		}
	}

	stats.Hits = len(out)

	return out, stats
}

func matchRecord(dst []Match, ev vulncore.ExecEvent, rec *Record) ([]Match, bool) {
	if len(rec.Imports) == 0 {
		return append(dst, packageMatch(rec)), false
	}

	before := len(dst)
	sawSymbolLevel := false

	for j := range rec.Imports {
		imp := &rec.Imports[j]
		if imp.Path != ev.Package || !platformAffected(imp, ev) {
			continue
		}

		if len(imp.Symbols) == 0 {
			dst = append(dst, packageMatch(rec))
			continue
		}

		sawSymbolLevel = true
		if symbolNamed(imp, ev.Symbol) {
			dst = append(dst, symbolMatch(rec))
		}
	}

	return dst, len(dst) == before && sawSymbolLevel
}

func symbolNamed(imp *Import, executing string) bool {
	for _, sym := range imp.Symbols {
		if symbol.FromOSV(imp.Path, sym) == executing {
			return true
		}
	}

	return false
}

func packageMatch(rec *Record) Match {
	return Match{OSVID: rec.OSVID, Severity: rec.Severity, MatchKind: vulncore.MatchPackage}
}

func symbolMatch(rec *Record) Match {
	return Match{OSVID: rec.OSVID, Severity: rec.Severity, MatchKind: vulncore.MatchSymbol}
}
