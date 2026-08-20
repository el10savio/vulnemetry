package resolve

import (
	"runtime/debug"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/el10savio/vulnemetry/vulncore"
)

func buildInfo(mainVersion string) *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.24.5",
		Main:      debug.Module{Path: "github.com/el10savio/vulnemetry/e2e", Version: mainVersion},
		Deps: []*debug.Module{
			{Path: "golang.org/x/text", Version: "v0.3.6"},
			{Path: "gopkg.in/yaml.v2", Version: "v2.2.2"},
			{Path: "github.com/tidwall/gjson", Version: "v1.6.3"},
			{
				Path:    "github.com/tidwall/match",
				Version: "v1.0.1",
				Replace: &debug.Module{Path: "github.com/forked/match", Version: "v1.0.2"},
			},
		},
	}
}

func TestResolve(t *testing.T) {
	type args struct {
		pprof string
	}
	type want struct {
		symbol  string
		pkg     string
		module  string
		version string
		reason  string
	}

	r := New(buildInfo("(devel)"))

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "dependency in a sub-package",
			args: args{pprof: "golang.org/x/text/language.Parse"},
			want: want{
				symbol:  "golang.org/x/text/language.Parse",
				pkg:     "golang.org/x/text/language",
				module:  "golang.org/x/text",
				version: "0.3.6",
			},
		},
		{
			name: "dotted module path with pointer receiver",
			args: args{pprof: "gopkg.in/yaml.v2.(*Decoder).Decode"},
			want: want{
				symbol:  "gopkg.in/yaml.v2.Decoder.Decode",
				pkg:     "gopkg.in/yaml.v2",
				module:  "gopkg.in/yaml.v2",
				version: "2.2.2",
			},
		},
		{
			name: "stdlib resolves to the pseudo-module keyed by Go version",
			args: args{pprof: "net/http.(*Transport).RoundTrip"},
			want: want{
				symbol:  "net/http.Transport.RoundTrip",
				pkg:     "net/http",
				module:  vulncore.StdlibModule,
				version: "1.24.5",
			},
		},
		{
			name: "replace directive reports the replacement version",
			args: args{pprof: "github.com/tidwall/match.Match"},
			want: want{
				symbol:  "github.com/tidwall/match.Match",
				pkg:     "github.com/tidwall/match",
				module:  "github.com/tidwall/match",
				version: "1.0.2",
			},
		},
		{
			name: "main module at (devel) is unversioned, so uncheckable",
			args: args{pprof: "github.com/el10savio/vulnemetry/e2e.Run"},
			want: want{reason: ResolveMissDevel},
		},
		{
			name: "unknown third-party module",
			args: args{pprof: "github.com/nowhere/absent.Do"},
			want: want{reason: ResolveMissUnknown},
		},
		{
			name: "compiler-generated name",
			args: args{pprof: "gopkg.in/yaml.v2.glob..func1"},
			want: want{reason: ResolveMissSynthetic},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frame, reason := r.Resolve(tt.args.pprof)

			assert.Equal(t, tt.want, want{
				symbol:  frame.Symbol,
				pkg:     frame.Package,
				module:  frame.Module,
				version: frame.Version,
				reason:  reason,
			})
		})
	}
}

func TestResolveMainModule(t *testing.T) {
	type args struct {
		mainVersion string
	}
	type want struct {
		module  string
		version string
		reason  string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a tagged main module resolves like any other",
			args: args{mainVersion: "v1.2.3"},
			want: want{module: "github.com/el10savio/vulnemetry/e2e", version: "1.2.3"},
		},
		{
			name: "an untagged main module is refused rather than guessed at",
			args: args{mainVersion: "(devel)"},
			want: want{reason: ResolveMissDevel},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := New(buildInfo(tt.args.mainVersion))
			frame, reason := r.Resolve("github.com/el10savio/vulnemetry/e2e.Run")

			assert.Equal(t, tt.want, want{
				module:  frame.Module,
				version: frame.Version,
				reason:  reason,
			})
		})
	}
}

func TestResolveIsMemoized(t *testing.T) {
	type args struct {
		names []string
	}
	type want struct {
		stable       bool
		cacheEntries int
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the same name resolves once and is answered from the cache",
			args: args{names: []string{
				"golang.org/x/text/language.Parse",
				"golang.org/x/text/language.Parse",
			}},
			want: want{stable: true, cacheEntries: 1},
		},
		{
			name: "a miss is cached alongside a hit",
			args: args{names: []string{
				"golang.org/x/text/language.Parse",
				"github.com/nowhere/absent.Do",
				"golang.org/x/text/language.Parse",
			}},
			want: want{stable: true, cacheEntries: 2},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := New(buildInfo("(devel)"))

			type answer struct {
				frame  vulncore.Frame
				reason string
			}
			seen := map[string]answer{}
			stable := true

			for _, n := range tt.args.names {
				frame, reason := r.Resolve(n)
				if prev, ok := seen[n]; ok && (prev.frame != frame || prev.reason != reason) {
					stable = false
				}
				seen[n] = answer{frame: frame, reason: reason}
			}

			assert.Equal(t, tt.want, want{stable: stable, cacheEntries: len(r.cache)})
		})
	}
}

func TestResolveWithEmptyBuildInfo(t *testing.T) {
	type args struct {
		pprof string
	}
	type want struct {
		module string
		reason string
	}

	r := New(&debug.BuildInfo{GoVersion: "go1.24.5"})

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "stdlib still resolves, since it needs only the Go version",
			args: args{pprof: "net/http.(*Transport).RoundTrip"},
			want: want{module: vulncore.StdlibModule},
		},
		{
			name: "a third-party frame has no module to resolve to",
			args: args{pprof: "golang.org/x/text/language.Parse"},
			want: want{reason: ResolveMissUnknown},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frame, reason := r.Resolve(tt.args.pprof)
			assert.Equal(t, tt.want, want{module: frame.Module, reason: reason})
		})
	}
}

func TestResolveDropsStdlibUnderADevelToolchain(t *testing.T) {
	type args struct {
		pprof string
	}
	type want struct {
		module  string
		version string
		reason  string
	}

	r := New(&debug.BuildInfo{
		GoVersion: "devel go1.26-abc123",
		Main:      debug.Module{Path: "example.com/app", Version: "v1.0.0"},
	})

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a stdlib frame has no comparable Go version",
			args: args{pprof: "net/http.(*Transport).RoundTrip"},
			want: want{reason: ResolveMissGoVersion},
		},
		{
			name: "the main module is unaffected by the toolchain version",
			args: args{pprof: "example.com/app.Run"},
			want: want{module: "example.com/app", version: "1.0.0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frame, reason := r.Resolve(tt.args.pprof)

			assert.Equal(t, tt.want, want{
				module:  frame.Module,
				version: frame.Version,
				reason:  reason,
			})
		})
	}
}

func TestResolveVersionOnlyReplace(t *testing.T) {
	type args struct {
		pprof string
	}
	type want struct {
		module  string
		version string
		reason  string
	}

	r := New(&debug.BuildInfo{
		GoVersion: "go1.24.5",
		Main:      debug.Module{Path: "example.com/app", Version: "v1.0.0"},
		Deps: []*debug.Module{{
			Path:    "golang.org/x/text",
			Version: "v0.3.8",
			Replace: &debug.Module{Path: "golang.org/x/text", Version: "v0.3.6"},
		}},
	})

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the replacement version is reported, not the required one",
			args: args{pprof: "golang.org/x/text/language.Parse"},
			want: want{module: "golang.org/x/text", version: "0.3.6"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frame, reason := r.Resolve(tt.args.pprof)

			assert.Equal(t, tt.want, want{
				module:  frame.Module,
				version: frame.Version,
				reason:  reason,
			})
		})
	}
}

func TestResolvePrefersTheLongestModulePrefix(t *testing.T) {
	type args struct {
		pprof string
	}
	type want struct {
		module  string
		version string
		reason  string
	}

	r := New(&debug.BuildInfo{
		GoVersion: "go1.24.5",
		Main:      debug.Module{Path: "example.com/app", Version: "v1.0.0"},
		Deps: []*debug.Module{
			{Path: "golang.org/x/text", Version: "v0.3.6"},
			{Path: "golang.org/x/text/nested", Version: "v1.9.9"},
		},
	})

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the nested module owns its own packages",
			args: args{pprof: "golang.org/x/text/nested/deep.Do"},
			want: want{module: "golang.org/x/text/nested", version: "1.9.9"},
		},
		{
			name: "the parent module owns everything else",
			args: args{pprof: "golang.org/x/text/language.Parse"},
			want: want{module: "golang.org/x/text", version: "0.3.6"},
		},
		{
			name: "a prefix that is not on a path boundary is not a match",
			args: args{pprof: "golang.org/x/text/nestedother.Do"},
			want: want{module: "golang.org/x/text", version: "0.3.6"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frame, reason := r.Resolve(tt.args.pprof)

			assert.Equal(t, tt.want, want{
				module:  frame.Module,
				version: frame.Version,
				reason:  reason,
			})
		})
	}
}

func TestResolveIsSafeUnderConcurrentUse(t *testing.T) {
	r := New(buildInfo("(devel)"))

	names := []string{
		"golang.org/x/text/language.Parse",
		"gopkg.in/yaml.v2.(*Decoder).Decode",
		"net/http.(*Transport).RoundTrip",
		"github.com/nowhere/absent.Do",
		"gopkg.in/yaml.v2.glob..func1",
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 200; n++ {
				name := names[n%len(names)]
				frame, reason := r.Resolve(name)
				again, reasonAgain := r.Resolve(name)
				assert.Equal(t, frame, again)
				assert.Equal(t, reason, reasonAgain)
			}
		}()
	}
	wg.Wait()
}

func TestIsStdlibPackage(t *testing.T) {
	type args struct {
		pkg string
	}
	type want struct {
		stdlib bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "a top-level stdlib package", args: args{pkg: "runtime"}, want: want{stdlib: true}},
		{name: "a nested stdlib package", args: args{pkg: "net/http"}, want: want{stdlib: true}},
		{
			name: "a deeply nested stdlib package",
			args: args{pkg: "crypto/tls/internal/fips140tls"},
			want: want{stdlib: true},
		},
		{
			name: "a module path is not stdlib",
			args: args{pkg: "golang.org/x/text/language"},
			want: want{stdlib: false},
		},
		{
			name: "a dotted first element alone is not stdlib",
			args: args{pkg: "gopkg.in"},
			want: want{stdlib: false},
		},
		{name: "empty is not stdlib", args: args{pkg: ""}, want: want{stdlib: false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{stdlib: isStdlibPackage(tt.args.pkg)})
		})
	}
}

func TestNormalizeVersion(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		version string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "a tagged version loses its v", args: args{in: "v0.3.6"}, want: want{version: "0.3.6"}},
		{
			name: "a prerelease keeps everything after the v",
			args: args{in: "v1.20.0-rc.1"},
			want: want{version: "1.20.0-rc.1"},
		},
		{
			name: "a pseudo-version",
			args: args{in: "v0.0.0-20210107192922-496545a6307b"},
			want: want{version: "0.0.0-20210107192922-496545a6307b"},
		},
		{name: "a version with no v is unchanged", args: args{in: "0.3.6"}, want: want{version: "0.3.6"}},
		{
			name: "the devel placeholder is left for the caller to reject",
			args: args{in: "(devel)"},
			want: want{version: "(devel)"},
		},
		{name: "empty", args: args{in: ""}, want: want{version: ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{version: normalizeVersion(tt.args.in)})
		})
	}
}

func TestNormalizeGoVersion(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		version string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "a patch release", args: args{in: "go1.24.5"}, want: want{version: "1.24.5"}},
		{name: "a minor release with no patch", args: args{in: "go1.21"}, want: want{version: "1.21"}},
		{
			name: "a release candidate keeps its numeric core",
			args: args{in: "go1.22rc1"},
			want: want{version: "1.22"},
		},
		{name: "a beta keeps its numeric core", args: args{in: "go1.23beta2"}, want: want{version: "1.23"}},
		{
			name: "a devel toolchain is not comparable",
			args: args{in: "devel go1.26-abc"},
			want: want{version: ""},
		},
		{name: "a bare version with no go prefix", args: args{in: "1.24.5"}, want: want{version: ""}},
		{name: "the go prefix alone", args: args{in: "go"}, want: want{version: ""}},
		{name: "a non-numeric version", args: args{in: "gotip"}, want: want{version: ""}},
		{name: "empty", args: args{in: ""}, want: want{version: ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{version: normalizeGoVersion(tt.args.in)})
		})
	}
}
