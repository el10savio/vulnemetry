package osv

import (
	"sort"
	"testing"

	"golang.org/x/mod/semver"
)

func referenceVersionAffected(version string, ranges []Range) bool {
	v := "v" + version
	if !semver.IsValid(v) {
		return false
	}
	for _, r := range ranges {
		if r.Type != "" && r.Type != "SEMVER" {
			continue
		}
		open, isOpen := "", false
		for _, e := range r.Events {
			switch {
			case e.Introduced != "":
				if !isOpen {
					open, isOpen = e.Introduced, true
				}
			case e.Fixed != "" && isOpen:
				if inInterval(v, open, e.Fixed) {
					return true
				}
				isOpen = false
			}
		}
		if isOpen && inInterval(v, open, "") {
			return true
		}
	}
	return false
}

func inInterval(v, introduced, fixed string) bool {
	if introduced != "0" {
		iv := "v" + introduced
		if !semver.IsValid(iv) || semver.Compare(v, iv) < 0 {
			return false
		}
	}
	if fixed == "" {
		return true
	}
	fv := "v" + fixed
	if !semver.IsValid(fv) {
		return true
	}
	return semver.Compare(v, fv) < 0
}

func FuzzVersionAffected(f *testing.F) {
	f.Add("1.19.5", "0", "1.19.6", "1.20.0-0", "1.20.1", uint8(0b1010))
	f.Add("0.3.6", "0", "0.3.7", "", "", uint8(0b0010))
	f.Add("1.5.0", "1.5.0", "1.6.0", "", "", uint8(0b0010))
	f.Add("99.0.0", "0", "", "", "", uint8(0b0000))
	f.Add("(devel)", "0", "1.0.0", "", "", uint8(0b0010))

	f.Fuzz(func(t *testing.T, version, e0, e1, e2, e3 string, kinds uint8) {
		events := buildEvents([]string{e0, e1, e2, e3}, kinds)
		if len(events) == 0 {
			return
		}

		want := versionAffected(version, wrap(events))
		permute(events, func(p []RangeEvent) {
			if got := versionAffected(version, wrap(p)); got != want {
				t.Fatalf("versionAffected(%q) depends on event order: %v for %+v, %v for %+v",
					version, want, events, got, p)
			}
		})

		if hasCoincidentBounds(events) {
			return
		}
		asc := ascending(events)
		if got, ref := versionAffected(version, wrap(asc)), referenceVersionAffected(version, wrap(asc)); got != ref {
			t.Fatalf("versionAffected(%q, %+v) = %v, declarative reference says %v",
				version, asc, got, ref)
		}
	})
}

func hasCoincidentBounds(events []RangeEvent) bool {
	for _, a := range events {
		if a.Introduced == "" {
			continue
		}
		for _, b := range events {
			if b.Fixed == "" {
				continue
			}
			if compareBound(a.Introduced, true, b.Fixed, false) == 0 {
				return true
			}
		}
	}
	return false
}

func wrap(events []RangeEvent) []Range {
	return []Range{{Type: "SEMVER", Events: events}}
}

func buildEvents(versions []string, kinds uint8) []RangeEvent {
	var out []RangeEvent
	for i, v := range versions {
		if v == "" {
			continue
		}
		if kinds&(1<<uint(i)) != 0 {
			out = append(out, RangeEvent{Fixed: v})
			continue
		}
		out = append(out, RangeEvent{Introduced: v})
	}
	return out
}

func ascending(events []RangeEvent) []RangeEvent {
	out := append([]RangeEvent(nil), events...)
	bound := func(e RangeEvent) (string, bool) {
		if e.Introduced != "" {
			return e.Introduced, true
		}
		return e.Fixed, false
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, aIntro := bound(out[i])
		b, bIntro := bound(out[j])
		if c := compareBound(a, aIntro, b, bIntro); c != 0 {
			return c < 0
		}
		return aIntro && !bIntro
	})
	return out
}

func compareBound(a string, aIntro bool, b string, bIntro bool) int {
	aZero, bZero := aIntro && a == "0", bIntro && b == "0"
	switch {
	case aZero && bZero:
		return 0
	case aZero:
		return -1
	case bZero:
		return 1
	}
	av, bv := semver.IsValid("v"+a), semver.IsValid("v"+b)
	switch {
	case av && !bv:
		return -1
	case !av && bv:
		return 1
	case !av && !bv:
		return 0
	}
	return semver.Compare("v"+a, "v"+b)
}

func permute(events []RangeEvent, fn func([]RangeEvent)) {
	p := append([]RangeEvent(nil), events...)
	var rec func(int)
	rec = func(k int) {
		if k == len(p) {
			fn(append([]RangeEvent(nil), p...))
			return
		}
		for i := k; i < len(p); i++ {
			p[k], p[i] = p[i], p[k]
			rec(k + 1)
			p[k], p[i] = p[i], p[k]
		}
	}
	rec(0)
}
