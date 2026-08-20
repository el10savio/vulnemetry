package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

type status string

const (
	statusPass status = "PASS"
	statusFail status = "FAIL"
	statusInfo status = "INFO"
)

type checkResult struct {
	ID     string
	Name   string
	Status status
	Detail []string
}

func pass(id, name string, detail ...string) checkResult {
	return checkResult{ID: id, Name: name, Status: statusPass, Detail: detail}
}

func fail(id, name string, detail ...string) checkResult {
	return checkResult{ID: id, Name: name, Status: statusFail, Detail: detail}
}

func info(id, name string, detail ...string) checkResult {
	return checkResult{ID: id, Name: name, Status: statusInfo, Detail: detail}
}

func checkAll(manifests []Manifest, rows []hit, db *osv.DB) []checkResult {
	out := []checkResult{
		checkPrecondition(manifests, rows, db),
	}
	if out[0].Status == statusFail {
		return out
	}

	out = append(out,
		checkExecutedAreReported(manifests, rows),
		checkDormantAreAbsent(manifests, rows),
		checkAttribution(manifests, rows),
		checkSelfContained(rows),
		checkSymbolsAreDeclared(rows, db),
		checkMatchKind(manifests, rows, db),
		checkRare(manifests, rows),
	)

	return out
}

func checkPrecondition(manifests []Manifest, rows []hit, db *osv.DB) checkResult {
	const (
		id   = "0"
		name = "precondition: the pipeline flowed, and the database still supports these claims"
	)

	if len(rows) == 0 {
		return fail(id, name,
			"no rows reached Prometheus at all.",
			"Every absence check below would pass for the wrong reason, so nothing else was run.",
			"Check: docker compose -f demo/docker-compose.yml logs collector checkout cart")
	}

	problems := claimsStillSupported(manifests, db)
	if len(problems) > 0 {
		return fail(id, name, problems...)
	}

	return pass(id, name, fmt.Sprintf("%d rows; every asserted advisory present and symbol-level", len(rows)))
}

func claimsStillSupported(manifests []Manifest, db *osv.DB) []string {
	var problems []string

	for _, m := range manifests {
		claims := append(append([]Claim{}, m.Executed...), m.Dormant...)
		for _, c := range claims {
			for _, osvID := range c.Advisories {
				problems = append(problems, claimProblem(m.Service, c, osvID, db)...)
			}
		}
	}

	return problems
}

func claimProblem(service string, c Claim, osvID string, db *osv.DB) []string {
	syms, symbolLevel := symbolsFor(db, c.Module, osvID)

	switch {
	case syms == nil:
		return []string{fmt.Sprintf(
			"%s (%s, declared by %s) is not in the database — withdrawn, renamed, or gone. "+
				"Claims about it would prove nothing.", osvID, c.Module, service)}
	case !symbolLevel:
		return []string{fmt.Sprintf(
			"%s (%s) is no longer symbol-level. Package-level semantics make ANY symbol from "+
				"the package a finding, which changes what cases 2 and 6 mean.", osvID, c.Module)}
	}

	return nil
}

func checkExecutedAreReported(manifests []Manifest, rows []hit) checkResult {
	const (
		id   = "1"
		name = "executed code IS reported"
	)

	var missing, found []string
	for _, m := range manifests {
		if m.Rare {
			continue
		}
		seen := reportedAdvisories(rows, m.Service)
		for _, osvID := range Advisories(m.Executed) {
			if seen[osvID] {
				found = append(found, fmt.Sprintf("%s -> %s", m.Service, osvID))
				continue
			}
			missing = append(missing, fmt.Sprintf(
				"%s executes the code behind %s continuously, but no row reported it", m.Service, osvID))
		}
	}

	if len(missing) > 0 {
		return fail(id, name, missing...)
	}

	return pass(id, name, strings.Join(found, ", "))
}

func reportedAdvisories(rows []hit, service string) map[string]bool {
	seen := map[string]bool{}
	for _, h := range rowsForService(rows, service) {
		seen[h.OSVID] = true
	}

	return seen
}

func checkDormantAreAbsent(manifests []Manifest, rows []hit) checkResult {
	const (
		id   = "2"
		name = "manifest presence is NOT execution"
	)

	reasons := dormantReasons(manifests)
	if len(reasons) == 0 {
		return fail(id, name, "no program declared any dormant advisory, so this check proves nothing")
	}

	if unobserved := silentServices(manifests, rows); len(unobserved) > 0 {
		return fail(id, name, dedupe(unobserved)...)
	}

	var violations []string
	for _, h := range rows {
		if why, dormant := reasons[h.OSVID]; dormant {
			violations = append(violations, fmt.Sprintf(
				"%s was reported executing by %s as %q, but it never runs: %s",
				h.OSVID, h.Service, h.Symbol, why))
		}
	}
	if len(violations) > 0 {
		return fail(id, name, dedupe(violations)...)
	}

	return pass(id, name, "never reported: "+strings.Join(sortedKeys(reasons), ", "))
}

func dormantReasons(manifests []Manifest) map[string]string {
	reasons := map[string]string{}
	for _, m := range manifests {
		for _, c := range m.Dormant {
			for _, osvID := range c.Advisories {
				reasons[osvID] = fmt.Sprintf("%s — %s (%s)", c.Module, c.Reason, m.Service)
			}
		}
	}

	return reasons
}

func silentServices(manifests []Manifest, rows []hit) []string {
	var unobserved []string
	for _, m := range manifests {
		if len(m.Dormant) == 0 || len(rowsForService(rows, m.Service)) > 0 {
			continue
		}

		unobserved = append(unobserved, fmt.Sprintf(
			"%s declares dormant advisories but reported nothing at all, so its silence "+
				"proves nothing — the collector may simply never have received from it", m.Service))
	}

	return unobserved
}

func checkAttribution(manifests []Manifest, rows []hit) checkResult {
	const (
		id   = "3"
		name = "findings are attributed to the service that executed them"
	)

	owner := executedOwners(manifests)

	var strays []string
	for _, h := range rows {
		want, known := owner[h.OSVID]
		if !known {
			continue
		}
		if h.Service != want {
			strays = append(strays, fmt.Sprintf(
				"%s is %s's declared advisory but was reported by %s (symbol %s)",
				h.OSVID, want, h.Service, h.Symbol))
		}
	}
	if len(strays) > 0 {
		return info(id, name, append([]string{"unexpected attribution — verify before treating as a defect:"},
			dedupe(strays)...)...)
	}

	return pass(id, name, "every declared advisory appeared only under its own service")
}

func executedOwners(manifests []Manifest) map[string]string {
	owner := map[string]string{}
	for _, m := range manifests {
		for _, osvID := range Advisories(m.Executed) {
			owner[osvID] = m.Service
		}
	}

	return owner
}

func checkSelfContained(rows []hit) checkResult {
	const (
		id   = "4"
		name = "rows are self-contained"
	)

	var bad []string
	for _, h := range rows {
		switch {
		case h.Service == "", h.Module == "", h.Version == "", h.Symbol == "":
			bad = append(bad, fmt.Sprintf("%s: service=%q module=%q version=%q symbol=%q",
				h.OSVID, h.Service, h.Module, h.Version, h.Symbol))
		case h.Version == "unknown" || h.Version == "(devel)":
			bad = append(bad, fmt.Sprintf("%s (%s): version resolved to %q",
				h.OSVID, h.Module, h.Version))
		case h.Samples == 0:
			bad = append(bad, fmt.Sprintf("%s (%s): zero sample weight", h.OSVID, h.Symbol))
		}
	}
	if len(bad) > 0 {
		return fail(id, name, dedupe(bad)...)
	}

	return pass(id, name, "module, version, symbol, service and sample weight present on every row")
}

func checkSymbolsAreDeclared(rows []hit, db *osv.DB) checkResult {
	const (
		id   = "5"
		name = "reported symbols use the form the database declares"
	)

	bad, skipped, checked := auditSymbols(rows, db)
	if len(bad) > 0 {
		return fail(id, name, dedupe(bad)...)
	}
	if checked == 0 {
		return info(id, name, "no symbol-level rows to check")
	}

	detail := []string{fmt.Sprintf("%d symbol-level rows, all declared", checked)}
	if len(skipped) > 0 {
		detail = append(detail, "skipped (not in this check's database copy): "+
			strings.Join(dedupe(skipped), ", "))
	}

	return pass(id, name, detail...)
}

func auditSymbols(rows []hit, db *osv.DB) (bad, skipped []string, checked int) {
	for _, h := range rows {
		if h.MatchKind != vulncore.MatchSymbol {
			continue
		}

		declared, symbolLevel := symbolsFor(db, h.Module, h.OSVID)
		if declared == nil || !symbolLevel {
			skipped = append(skipped, fmt.Sprintf("%s (%s)", h.OSVID, h.Module))
			continue
		}

		checked++
		if !declared[h.Symbol] {
			bad = append(bad, fmt.Sprintf(
				"%s reported %q for %s, which is not in that advisory's declared symbol set",
				h.Service, h.Symbol, h.OSVID))
		}
	}

	return bad, skipped, checked
}

func checkMatchKind(manifests []Manifest, rows []hit, db *osv.DB) checkResult {
	const (
		id   = "6"
		name = "symbol-level advisories produce symbol-level matches"
	)

	want := symbolLevelExecuted(manifests, db)

	degraded, checked := auditMatchKind(rows, want)
	if len(degraded) > 0 {
		return fail(id, name, dedupe(degraded)...)
	}
	if checked == 0 {
		return info(id, name, "no rows for symbol-level declared advisories")
	}

	return pass(id, name, fmt.Sprintf("%d rows, all match_kind=symbol", checked))
}

func symbolLevelExecuted(manifests []Manifest, db *osv.DB) map[string]bool {
	want := map[string]bool{}
	for _, m := range manifests {
		if m.Rare {
			continue
		}

		for _, c := range m.Executed {
			for _, osvID := range c.Advisories {
				if _, symbolLevel := symbolsFor(db, c.Module, osvID); symbolLevel {
					want[osvID] = true
				}
			}
		}
	}

	return want
}

func auditMatchKind(rows []hit, want map[string]bool) (degraded []string, checked int) {
	for _, h := range rows {
		if !want[h.OSVID] {
			continue
		}

		checked++
		if h.MatchKind != vulncore.MatchSymbol {
			degraded = append(degraded, fmt.Sprintf(
				"%s (%s) matched as %q, but the advisory names symbols explicitly",
				h.OSVID, h.Service, h.MatchKind))
		}
	}

	return degraded, checked
}

func checkRare(manifests []Manifest, rows []hit) checkResult {
	const (
		id   = "7"
		name = "sampling gap (observed, never asserted)"
	)

	var detail []string
	for _, m := range manifests {
		if !m.Rare {
			continue
		}

		detail = append(detail, rareDetail(m, rows))
	}

	if len(detail) == 0 {
		detail = []string{"no program declared itself rare"}
	}

	return info(id, name, detail...)
}

func rareDetail(m Manifest, rows []hit) string {
	seen := reportedAdvisories(rows, m.Service)

	if len(seen) == 0 {
		return fmt.Sprintf(
			"%s produced nothing, as expected: it runs far below the sampling floor. "+
				"That is the documented limitation, not a failure — and NOT evidence it is safe.",
			m.Service)
	}

	return fmt.Sprintf(
		"%s produced %v this run. The rare path was caught, which is allowed: sampling gives a "+
			"lower bound, so occasional capture is expected over enough windows.",
		m.Service, sortedKeys(seen))
}

func rowsForService(rows []hit, service string) []hit {
	var out []hit
	for _, h := range rows {
		if h.Service == service {
			out = append(out, h)
		}
	}

	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}

	var out []string
	for _, s := range in {
		if seen[s] {
			continue
		}

		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)

	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)

	return out
}
