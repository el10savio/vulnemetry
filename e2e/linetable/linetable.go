package linetable

import (
	"errors"
	"fmt"
	"path"
	"runtime/debug"
	"sort"
	"strings"

	"debug/buildinfo"

	"github.com/el10savio/vulnemetry/vulncore/symbol"
)

type Finding struct {
	Symbol   string
	File     string
	Line     int
	Detail   string
	Expected string
	Got      string
}

type ModuleReport struct {
	Module       Module
	Skipped      string
	SourceFiles  int
	SourceSyms   int
	ParseSkipped int

	Symbols    int
	Positioned int
	NameAgreed int

	NoDeclaration []Finding
	Unpositioned  []Finding
	NameDisagree  []Finding
}

type Report struct {
	Binary     string
	MainModule string
	OutOfScope int
	Modules    []ModuleReport
}

func Verify(binary string, fetcher SourceFetcher) (*Report, error) {
	bi, err := buildinfo.ReadFile(binary)
	if err != nil {
		return nil, fmt.Errorf("read build info from %s: %w", binary, err)
	}
	syms, err := Symbols(binary)
	if err != nil {
		return nil, err
	}

	mods := modulesOf(bi)
	rep := &Report{Binary: binary, MainModule: bi.Main.Path}

	byModule := groupByOwner(syms, mods, rep)

	for _, m := range mods {
		owned := byModule[m.Path+"@"+m.Version]
		if len(owned) == 0 {
			continue
		}

		rep.Modules = append(rep.Modules, checkModule(m, owned, fetcher))
	}
	sort.Slice(rep.Modules, func(i, j int) bool { return rep.Modules[i].Module.Path < rep.Modules[j].Module.Path })

	return rep, nil
}

func groupByOwner(syms []Symbol, mods []Module, rep *Report) map[string][]Symbol {
	byModule := make(map[string][]Symbol)
	for _, s := range syms {
		m, rel, ok := attribute(s.File, mods)
		if !ok {
			rep.OutOfScope++
			continue
		}

		s.File = rel
		byModule[m.Path+"@"+m.Version] = append(byModule[m.Path+"@"+m.Version], s)
	}

	return byModule
}

func checkModule(m Module, syms []Symbol, fetcher SourceFetcher) ModuleReport {
	out := ModuleReport{Module: m, Symbols: len(syms)}

	src, err := fetcher.Source(m)
	if err != nil {
		out.Skipped = skipReason(err)
		return out
	}
	if c, ok := src.(interface{ Close() error }); ok {
		defer c.Close() //nolint:errcheck // read-only source tree
	}

	idx, parseSkipped, err := FromFS(src, ZipRoot(m))
	if err != nil {
		out.Skipped = fmt.Sprintf("parse source: %v", err)
		return out
	}
	out.SourceFiles, out.SourceSyms, out.ParseSkipped = len(idx), idx.Symbols(), parseSkipped

	for _, s := range syms {
		out.checkSymbol(m, s, idx)
	}

	return out
}

func skipReason(err error) string {
	if errors.Is(err, ErrNoChecksum) {
		return "no recorded checksum (filesystem replace?)"
	}

	return err.Error()
}

func (out *ModuleReport) checkSymbol(m Module, s Symbol, idx Index) {
	e, ok := out.position(s, idx)
	if !ok {
		return
	}

	got, ok := canonicalOf(s.Name)
	if !ok {
		return
	}

	want := declaredName(m, e)
	if got == want {
		out.NameAgreed++
		return
	}

	out.NameDisagree = append(out.NameDisagree, Finding{
		Symbol: s.Name, File: s.File, Line: s.Line,
		Expected: want, Got: got,
	})
}

func (out *ModuleReport) position(s Symbol, idx Index) (Extent, bool) {
	if why, ok := outOfScope(s); ok {
		out.NoDeclaration = append(out.NoDeclaration, Finding{
			Symbol: s.Name, File: s.File, Line: s.Line, Detail: why,
		})

		return Extent{}, false
	}

	e, ok := idx.Lookup(s.File, s.Line)
	if !ok {
		out.Unpositioned = append(out.Unpositioned, Finding{
			Symbol: s.Name, File: s.File, Line: s.Line,
			Detail: positionDetail(idx, s),
		})

		return Extent{}, false
	}

	out.Positioned++

	return e, true
}

func declaredName(m Module, e Extent) string {
	want := path.Join(m.Path, e.Package)
	if e.Package == "." {
		want = m.Path
	}

	return want + "." + e.Symbol
}

func outOfScope(s Symbol) (string, bool) {
	if !strings.HasSuffix(s.File, ".go") {
		return "position is in a non-Go source file", true
	}
	if _, ok := canonicalOf(s.Name); !ok {
		return "compiler-synthesized symbol with no source declaration", true
	}
	return "", false
}

func positionDetail(idx Index, s Symbol) string {
	if _, ok := idx[s.File]; !ok {
		return "file not present in module source"
	}
	return "line falls outside every declaration in the file"
}

func canonicalOf(name string) (string, bool) {
	pkg, sym, ok := symbol.Split(name, func(string) (string, bool) { return "", false })
	if !ok {
		return "", false
	}
	return symbol.Canonical(pkg, sym)
}

func modulesOf(bi *debug.BuildInfo) []Module {
	var out []Module
	for _, d := range bi.Deps {
		m := Module{Path: d.Path, Version: d.Version, Sum: d.Sum}
		if d.Replace != nil {
			m = Module{Path: d.Replace.Path, Version: d.Replace.Version, Sum: d.Replace.Sum}
			if m.Path == "" {
				m.Path = d.Path
			}
		}
		if m.Path == "" || m.Version == "" {
			continue
		}
		out = append(out, m)
	}
	return out
}

func attribute(file string, mods []Module) (Module, string, bool) {
	best, bestRel, found := Module{}, "", false
	for _, m := range mods {
		marker := m.Path + "@" + m.Version + "/"
		i := strings.Index(file, marker)
		if i < 0 {
			continue
		}
		rel := file[i+len(marker):]
		if !found || len(m.Path) > len(best.Path) {
			best, bestRel, found = m, rel, true
		}
	}
	return best, bestRel, found
}

func (r *Report) Failed() bool {
	for _, m := range r.Modules {
		if len(m.Unpositioned) > 0 {
			return true
		}
	}
	return false
}

func (r *Report) Checked() (symbols, positioned, nameAgreed int) {
	for _, m := range r.Modules {
		if m.Skipped != "" {
			continue
		}
		symbols += m.Symbols
		positioned += m.Positioned
		nameAgreed += m.NameAgreed
	}
	return symbols, positioned, nameAgreed
}
