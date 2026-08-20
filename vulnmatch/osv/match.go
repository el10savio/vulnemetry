package osv

// Version-range and platform predicates behind the cross-reference

import (
	"golang.org/x/mod/semver"

	"github.com/el10savio/vulnemetry/vulncore"
)

type Match struct {
	OSVID     string
	Severity  string
	MatchKind string
}

type MatchStats struct {
	Hits                int
	ModuleHitSymbolMiss int
}

func versionAffected(version string, ranges []Range) bool {
	v := "v" + version
	if !semver.IsValid(v) {
		return false
	}

	for _, r := range ranges {
		if r.Type != "" && r.Type != "SEMVER" {
			continue
		}

		if rangeAffects(v, r) {
			return true
		}
	}

	return false
}

func AmbiguousRange(r Range) bool {
	for i := range r.Events {
		intro := r.Events[i].Introduced
		if intro == "" || intro == "0" || !semver.IsValid("v"+intro) {
			continue
		}

		for j := range r.Events {
			fixed := r.Events[j].Fixed
			if fixed == "" || !semver.IsValid("v"+fixed) {
				continue
			}

			if semver.Compare("v"+intro, "v"+fixed) == 0 {
				return true
			}
		}
	}

	return false
}

func rangeAffects(v string, r Range) bool {
	intro, opened := latestIntroduction(v, r)
	if !opened {
		return false
	}

	return !closedByFix(v, r, intro)
}

func latestIntroduction(v string, r Range) (string, bool) {
	var intro string
	opened := false

	for _, e := range r.Events {
		if e.Introduced == "" {
			continue
		}
		if e.Introduced == "0" {
			opened = true
			continue
		}

		iv := "v" + e.Introduced
		if !semver.IsValid(iv) || semver.Compare(v, iv) < 0 {
			continue
		}

		opened = true
		if intro == "" || semver.Compare(iv, intro) > 0 {
			intro = iv
		}
	}

	return intro, opened
}

func closedByFix(v string, r Range, intro string) bool {
	for _, e := range r.Events {
		if e.Fixed == "" {
			continue
		}

		fv := "v" + e.Fixed
		if !semver.IsValid(fv) || semver.Compare(v, fv) < 0 {
			continue
		}

		if intro == "" || semver.Compare(fv, intro) >= 0 {
			return true
		}
	}

	return false
}

func platformAffected(imp *Import, ev vulncore.ExecEvent) bool {
	return listAllows(imp.GOOS, ev.GOOS) && listAllows(imp.GOARCH, ev.GOARCH)
}

func listAllows(allowed []string, got string) bool {
	if len(allowed) == 0 || got == "" {
		return true
	}

	for _, a := range allowed {
		if a == got {
			return true
		}
	}

	return false
}
