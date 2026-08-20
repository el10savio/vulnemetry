package resolve

// Package path to module@version

import (
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulncore/symbol"
)

const (
	ResolveMissDevel     = "devel"
	ResolveMissSynthetic = "synthetic"
	ResolveMissUnknown   = "unknown"
	ResolveMissGoVersion = "goversion"
)

type Resolver struct {
	modules  []string
	versions map[string]string
	mainPath string
	mainOK   bool
	goVer    string

	mu    sync.RWMutex
	cache map[string]resolved
}

type resolved struct {
	frame  vulncore.Frame
	reason string
}

func New(bi *debug.BuildInfo) *Resolver {
	r := &Resolver{
		versions: make(map[string]string),
		cache:    make(map[string]resolved),
		goVer:    normalizeGoVersion(bi.GoVersion),
	}

	for _, dep := range bi.Deps {
		r.indexDep(dep)
	}

	if bi.Main.Path != "" {
		r.mainPath = bi.Main.Path
		r.mainOK = bi.Main.Version != "" && bi.Main.Version != "(devel)"
		r.add(bi.Main.Path, bi.Main.Version)
	}

	sort.Slice(r.modules, func(i, j int) bool { return len(r.modules[i]) > len(r.modules[j]) })

	return r
}

func (r *Resolver) indexDep(dep *debug.Module) {
	if dep.Replace == nil {
		r.add(dep.Path, dep.Version)
		return
	}

	r.add(dep.Path, dep.Replace.Version)
	if dep.Replace.Path != dep.Path {
		r.add(dep.Replace.Path, dep.Replace.Version)
	}
}

func (r *Resolver) add(path, version string) {
	if path == "" {
		return
	}

	r.modules = append(r.modules, path)
	r.versions[path] = normalizeVersion(version)
}

func (r *Resolver) Resolve(name string) (vulncore.Frame, string) {
	r.mu.RLock()
	hit, ok := r.cache[name]
	r.mu.RUnlock()
	if ok {
		return hit.frame, hit.reason
	}

	res := r.resolveUncached(name)

	r.mu.Lock()
	r.cache[name] = res
	r.mu.Unlock()

	return res.frame, res.reason
}

func (r *Resolver) resolveUncached(name string) resolved {
	pkg, sym, ok := symbol.Split(name, r.longestModulePrefix)
	if !ok {
		return resolved{reason: ResolveMissSynthetic}
	}

	canonical, ok := symbol.Canonical(pkg, sym)
	if !ok {
		return resolved{reason: ResolveMissSynthetic}
	}

	module, version, reason := r.moduleFor(pkg)
	if reason != "" {
		return resolved{reason: reason}
	}

	return resolved{frame: vulncore.Frame{
		Symbol:  canonical,
		Package: pkg,
		Module:  module,
		Version: version,
	}}
}

func (r *Resolver) moduleFor(pkg string) (module, version, reason string) {
	if mod, ok := r.longestModulePrefix(pkg); ok {
		if mod == r.mainPath && !r.mainOK {
			return "", "", ResolveMissDevel
		}

		return mod, r.versions[mod], ""
	}

	if isStdlibPackage(pkg) {
		if r.goVer == "" {
			return "", "", ResolveMissGoVersion
		}

		return vulncore.StdlibModule, r.goVer, ""
	}

	return "", "", ResolveMissUnknown
}

func (r *Resolver) longestModulePrefix(name string) (string, bool) {
	for _, m := range r.modules {
		if !strings.HasPrefix(name, m) {
			continue
		}
		if len(name) == len(m) {
			return m, true
		}
		if c := name[len(m)]; c == '/' || c == '.' {
			return m, true
		}
	}

	return "", false
}

func isStdlibPackage(pkg string) bool {
	if pkg == "" {
		return false
	}
	first, _, _ := strings.Cut(pkg, "/")

	return !strings.Contains(first, ".")
}

func normalizeVersion(v string) string {
	return strings.TrimPrefix(v, "v")
}

func normalizeGoVersion(v string) string {
	if !strings.HasPrefix(v, "go") {
		return ""
	}
	v = strings.TrimPrefix(v, "go")
	if v == "" || v[0] < '0' || v[0] > '9' {
		return ""
	}

	for i, c := range v {
		if (c < '0' || c > '9') && c != '.' {
			return v[:i]
		}
	}

	return v
}
