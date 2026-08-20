package symbol

import (
	"strings"
	"testing"
)

var seedSymbols = []string{
	"golang.org/x/text/language.Parse",
	"gopkg.in/yaml%2ev2.(*Decoder).Decode",
	"gopkg.in/yaml.v2.(*parser).parse.func1",
	"github.com/tidwall/gjson.Map[go.shape.string,go.shape.int].Get",
	"github.com/tidwall/gjson.Do[go.shape.[]uint8]",
	"net/http.(*Transport).roundTrip",
	"runtime.mallocgc",
	"gopkg.in/yaml.v2.Unmarshal.deferwrap1",
	"golang.org/x/text/language.Parse.gowrap1",
	"gopkg.in/yaml.v2.(*Decoder).Decode-fm",
	"golang.org/x/text/language.Parse.func1.2",
	"type:.eq.[3]interface {}",
	"gopkg.in/yaml.v2.glob..func1",
	"gopkg.in/yaml.v2.init.0",
	"example.com/pkg/v2%2e1.Do",
	"",
	".",
	"..",
	"%",
	"%2",
	"%zz",
	"[",
	"]",
	"(*",
	"a.b.c.d.e.f",
}

func FuzzNormalizeSymbol(f *testing.F) {
	for _, s := range seedSymbols {
		f.Add(s)
	}
	f.Add("A[B[C[D]]].E")
	f.Add("(*T).M-fm-fm")

	f.Fuzz(func(t *testing.T, sym string) {
		got, ok := Normalize(sym)
		if !ok {
			if got != "" {
				t.Fatalf("Normalize(%q) returned %q alongside ok=false", sym, got)
			}
			return
		}

		if got == "" {
			t.Fatalf("Normalize(%q) accepted the symbol but produced an empty name", sym)
		}
		if strings.Contains(got, "[") {
			t.Fatalf("Normalize(%q) = %q still carries a type instantiation", sym, got)
		}
		if strings.Contains(got, "..") || strings.HasPrefix(got, ".") || strings.HasSuffix(got, ".") {
			t.Fatalf("Normalize(%q) = %q has an empty path component", sym, got)
		}

	})
}

func FuzzSplitPackageSymbol(f *testing.F) {
	for _, s := range seedSymbols {
		f.Add(s)
	}

	prefix := func(name string) (string, bool) {
		for _, m := range []string{"gopkg.in/yaml.v2", "golang.org/x/text", "github.com/a/b"} {
			if strings.HasPrefix(name, m) {
				return m, true
			}
		}
		return "", false
	}

	f.Fuzz(func(t *testing.T, name string) {
		pkg, sym, ok := Split(name, prefix)
		if !ok {
			return
		}

		if !strings.Contains(name, sym) {
			t.Fatalf("Split(%q) invented a symbol part %q", name, sym)
		}

		canonical, cok := Canonical(pkg, sym)
		if !cok {
			return
		}
		if canonical == "" {
			t.Fatalf("Canonical(%q, %q) accepted but produced an empty name", pkg, sym)
		}
		if pkg == "" {
			t.Fatalf("Canonical accepted %q with an empty package path, from %q", canonical, name)
		}
		if !strings.HasPrefix(canonical, pkg+".") {
			t.Fatalf("Canonical(%q, %q) = %q is not rooted at its package path", pkg, sym, canonical)
		}
	})
}

func FuzzUnescapePath(f *testing.F) {
	seeds := []string{
		"gopkg.in/yaml%2ev2", "a%2eb%2ec", "a%25b", "a%2", "a%", "a%zzb",
		"%", "%%", "%2e", "%2E", "", "no-escapes-here", "a%00b", "%ff",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		got := unescapePath(s)

		if len(got) > len(s) {
			t.Fatalf("unescapePath(%q) grew from %d to %d bytes", s, len(s), len(got))
		}
		if !strings.Contains(s, "%") && got != s {
			t.Fatalf("unescapePath(%q) = %q changed a string with nothing to unescape", s, got)
		}
	})
}

func FuzzCanonicalRoundTrip(f *testing.F) {
	for _, s := range seedSymbols {
		f.Add(s)
	}

	prefix := func(name string) (string, bool) {
		for _, m := range []string{"gopkg.in/yaml.v2", "golang.org/x/text"} {
			if strings.HasPrefix(name, m) {
				return m, true
			}
		}
		return "", false
	}

	f.Fuzz(func(t *testing.T, name string) {
		pkg, sym, ok := Split(name, prefix)
		if !ok {
			return
		}
		canonical, ok := Canonical(pkg, sym)
		if !ok {
			return
		}

		bare := strings.TrimPrefix(canonical, pkg+".")
		if bare == canonical {
			t.Fatalf("Canonical(%q, %q) = %q does not start with its own package path",
				pkg, sym, canonical)
		}
		if rejoined := FromOSV(pkg, bare); rejoined != canonical {
			t.Fatalf("the two sides disagree for %q: pprof side %q, OSV side %q",
				name, canonical, rejoined)
		}
	})
}
