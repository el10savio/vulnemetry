package linetable

import (
	"errors"
	"io/fs"
	"runtime/debug"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
)

func TestAttribute(t *testing.T) {
	type args struct {
		file    string
		modules []Module
	}
	type want struct {
		module string
		rel    string
		ok     bool
	}

	mods := []Module{
		{Path: "gopkg.in/yaml.v2", Version: "v2.2.2"},
		{Path: "golang.org/x/text", Version: "v0.3.6"},
		{Path: "golang.org/x/text/cmd", Version: "v0.3.6"},
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "trimpath form",
			args: args{file: "gopkg.in/yaml.v2@v2.2.2/decode.go", modules: mods},
			want: want{module: "gopkg.in/yaml.v2", rel: "decode.go", ok: true},
		},
		{
			name: "absolute module-cache form",
			args: args{file: "/root/go/pkg/mod/gopkg.in/yaml.v2@v2.2.2/decode.go", modules: mods},
			want: want{module: "gopkg.in/yaml.v2", rel: "decode.go", ok: true},
		},
		{
			name: "nested path inside a module",
			args: args{file: "golang.org/x/text@v0.3.6/language/parse.go", modules: mods},
			want: want{module: "golang.org/x/text", rel: "language/parse.go", ok: true},
		},
		{
			name: "a nested MODULE wins over its parent",
			args: args{file: "golang.org/x/text/cmd@v0.3.6/main.go", modules: mods},
			want: want{module: "golang.org/x/text/cmd", rel: "main.go", ok: true},
		},
		{
			name: "stdlib is owned by nothing here",
			args: args{file: "net/http/server.go", modules: mods},
			want: want{ok: false},
		},
		{
			name: "a different version is a different module",
			args: args{file: "gopkg.in/yaml.v2@v2.4.0/decode.go", modules: mods},
			want: want{ok: false},
		},
		{
			name: "the main module is not a dependency",
			args: args{file: "example.com/app/main.go", modules: mods},
			want: want{ok: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, rel, ok := attribute(tt.args.file, tt.args.modules)
			assert.Equal(t, tt.want, want{module: m.Path, rel: rel, ok: ok})
		})
	}
}

func TestModulesOfResolvesReplacements(t *testing.T) {
	type args struct {
		buildInfo *debug.BuildInfo
	}
	type want struct {
		modules []Module
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "replacements resolve to what shipped and local replaces are dropped",
			args: args{buildInfo: &debug.BuildInfo{Deps: []*debug.Module{
				{Path: "gopkg.in/yaml.v2", Version: "v2.4.0", Sum: "h1:new="},
				{
					Path: "golang.org/x/text", Version: "v0.3.8",
					Replace: &debug.Module{Path: "golang.org/x/text", Version: "v0.3.6", Sum: "h1:old="},
				},
				{
					Path: "example.com/a", Version: "v1.0.0",
					Replace: &debug.Module{Path: "example.com/b", Version: "v2.0.0", Sum: "h1:other="},
				},
				{Path: "example.com/local", Version: "v0.0.0", Replace: &debug.Module{Path: "../local"}},
			}}},
			want: want{modules: []Module{
				{Path: "gopkg.in/yaml.v2", Version: "v2.4.0", Sum: "h1:new="},
				{Path: "golang.org/x/text", Version: "v0.3.6", Sum: "h1:old="},
				{Path: "example.com/b", Version: "v2.0.0", Sum: "h1:other="},
			}},
		},
		{
			name: "a build with no dependencies yields no modules",
			args: args{buildInfo: &debug.BuildInfo{}},
			want: want{modules: nil},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{modules: modulesOf(tt.args.buildInfo)})
		})
	}
}

func TestOutOfScope(t *testing.T) {
	type args struct {
		symbol Symbol
	}
	type want struct {
		outOfScope bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an assembly body has no Go declaration anywhere",
			args: args{symbol: Symbol{
				Name: "example.com/x.writeBlocks", File: "xxhash_arm64.s", Line: 166}},
			want: want{outOfScope: true},
		},
		{
			name: "a package-variable initializer is emitted from a var declaration",
			args: args{symbol: Symbol{
				Name: "example.com/x.init.func1", File: "encode.go", Line: 417}},
			want: want{outOfScope: true},
		},
		{
			name: "a map initializer is likewise synthesized",
			args: args{symbol: Symbol{
				Name: "example.com/x.map.init.0", File: "errors.go", Line: 32}},
			want: want{outOfScope: true},
		},
		{
			name: "an ordinary function is in scope",
			args: args{symbol: Symbol{
				Name: "example.com/x.Parse", File: "parse.go", Line: 10}},
			want: want{outOfScope: false},
		},
		{
			name: "a closure is in scope, and resolves to its enclosing function",
			args: args{symbol: Symbol{
				Name: "example.com/x.Parse.func1", File: "parse.go", Line: 12}},
			want: want{outOfScope: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ok := outOfScope(tt.args.symbol)
			assert.Equal(t, tt.want, want{outOfScope: ok})
		})
	}
}

type fakeFetcher struct {
	files fstest.MapFS
	err   error
}

func (f *fakeFetcher) Source(Module) (fs.FS, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.files, nil
}

const modSource = `package yaml

func Unmarshal(in []byte) error {
	return nil
}

type Decoder struct{}

func (d *Decoder) Decode(v any) error {
	return nil
}
`

func TestCheckModule(t *testing.T) {
	type args struct {
		module  Module
		symbols []Symbol
		fetcher SourceFetcher
	}
	type want struct {
		skipped       string
		symbols       int
		positioned    int
		nameAgreed    int
		noDeclaration int
		unpositioned  int
		nameDisagree  int

		detail   string
		expected string
		got      string

		failed            bool
		checkedSymbols    int
		checkedPositioned int
	}

	m := Module{Path: "gopkg.in/yaml.v2", Version: "v2.2.2", Sum: "h1:x="}
	sourceOf := func(mod Module) *fakeFetcher {
		return &fakeFetcher{files: fstest.MapFS{
			ZipRoot(mod) + "/decode.go": &fstest.MapFile{Data: []byte(modSource)},
		}}
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "positions and names both agree",
			args: args{module: m, fetcher: sourceOf(m), symbols: []Symbol{
				{Name: "gopkg.in/yaml%2ev2.Unmarshal", File: "decode.go", Line: 3},
				{Name: "gopkg.in/yaml%2ev2.(*Decoder).Decode", File: "decode.go", Line: 10},
				{Name: "gopkg.in/yaml%2ev2.Unmarshal.func1", File: "decode.go", Line: 4},
				{Name: "gopkg.in/yaml%2ev2.init.func1", File: "decode.go", Line: 1},
			}},
			want: want{
				symbols: 4, positioned: 3, nameAgreed: 3, noDeclaration: 1,
				failed: false, checkedSymbols: 4, checkedPositioned: 3,
			},
		},
		{
			name: "a position outside every declaration is a failure",
			args: args{module: m, fetcher: sourceOf(m), symbols: []Symbol{
				{Name: "gopkg.in/yaml%2ev2.Unmarshal", File: "decode.go", Line: 999},
			}},
			want: want{
				symbols: 1, unpositioned: 1,
				detail:         "line falls outside every declaration in the file",
				failed:         true,
				checkedSymbols: 1,
			},
		},
		{
			name: "a name disagreement is not a failure",
			args: args{module: m, fetcher: sourceOf(m), symbols: []Symbol{
				{Name: "gopkg.in/yaml%2ev2.SomethingElse", File: "decode.go", Line: 3},
			}},
			want: want{
				symbols: 1, positioned: 1, nameAgreed: 0, nameDisagree: 1,
				expected: "gopkg.in/yaml.v2.Unmarshal",
				got:      "gopkg.in/yaml.v2.SomethingElse",
				failed:   false, checkedSymbols: 1, checkedPositioned: 1,
			},
		},
		{
			name: "an unverifiable module is skipped, not passed",
			args: args{
				module:  Module{Path: "example.com/local", Version: "v0.0.0"},
				fetcher: &fakeFetcher{err: ErrNoChecksum},
				symbols: []Symbol{{Name: "example.com/local.F", File: "f.go", Line: 1}},
			},
			want: want{
				skipped: "no recorded checksum (filesystem replace?)",
				symbols: 1,
				failed:  false, checkedSymbols: 0, checkedPositioned: 0,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mr := checkModule(tt.args.module, tt.args.symbols, tt.args.fetcher)
			rep := &Report{Modules: []ModuleReport{mr}}
			checkedSymbols, checkedPositioned, _ := rep.Checked()

			got := want{
				skipped:           mr.Skipped,
				symbols:           mr.Symbols,
				positioned:        mr.Positioned,
				nameAgreed:        mr.NameAgreed,
				noDeclaration:     len(mr.NoDeclaration),
				unpositioned:      len(mr.Unpositioned),
				nameDisagree:      len(mr.NameDisagree),
				failed:            rep.Failed(),
				checkedSymbols:    checkedSymbols,
				checkedPositioned: checkedPositioned,
			}
			if len(mr.Unpositioned) > 0 {
				got.detail = mr.Unpositioned[0].Detail
			}
			if len(mr.NameDisagree) > 0 {
				got.expected = mr.NameDisagree[0].Expected
				got.got = mr.NameDisagree[0].Got
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSourceRequiresAChecksum(t *testing.T) {
	type args struct {
		module Module
	}
	type want struct {
		fetched bool
		err     string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a module with no recorded sum is refused",
			args: args{module: Module{Path: "example.com/x", Version: "v1.0.0"}},
			want: want{err: "example.com/x@v1.0.0: no recorded checksum"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys, err := (&ProxyFetcher{}).Source(tt.args.module)

			got := want{fetched: fsys != nil}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
			assert.ErrorIs(t, err, ErrNoChecksum)
		})
	}
}

func TestProxyBase(t *testing.T) {
	type args struct {
		proxy string
	}
	type want struct {
		base string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a single URL",
			args: args{proxy: "https://proxy.example"},
			want: want{base: "https://proxy.example"},
		},
		{
			name: "the first URL of a list wins",
			args: args{proxy: "https://a.example,https://b.example"},
			want: want{base: "https://a.example"},
		},
		{
			name: "direct is skipped",
			args: args{proxy: "https://a.example,direct"},
			want: want{base: "https://a.example"},
		},
		{
			name: "off yields nothing",
			args: args{proxy: "off"},
			want: want{base: ""},
		},
		{
			name: "direct alone yields nothing",
			args: args{proxy: "direct"},
			want: want{base: ""},
		},
		{
			name: "the pipe separator is honoured too",
			args: args{proxy: "off|https://b.example"},
			want: want{base: "https://b.example"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{
				base: (&ProxyFetcher{Proxy: tt.args.proxy}).proxyBase(),
			})
		})
	}
}

func TestZipRootEscapesTheModulePath(t *testing.T) {
	type args struct {
		module Module
	}
	type want struct {
		root string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an uppercase element is escaped",
			args: args{module: Module{Path: "github.com/Masterminds/semver", Version: "v1.5.0"}},
			want: want{root: "github.com/!masterminds/semver@v1.5.0"},
		},
		{
			name: "an already-lowercase path is unchanged",
			args: args{module: Module{Path: "gopkg.in/yaml.v2", Version: "v2.2.2"}},
			want: want{root: "gopkg.in/yaml.v2@v2.2.2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{root: ZipRoot(tt.args.module)})
		})
	}
}

func TestSymbolsRejectsANonBinary(t *testing.T) {
	type args struct {
		path string
	}
	type want struct {
		symbols int
		err     string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a Go source file is not a binary",
			args: args{path: "verify_test.go"},
			want: want{err: "verify_test.go: not an ELF or Mach-O binary"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			syms, err := Symbols(tt.args.path)

			got := want{symbols: len(syms)}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestVerifyReportsAMissingBinary(t *testing.T) {
	type args struct {
		binary string
	}
	type want struct {
		report     bool
		isNotExist bool
		errHasPath bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a binary that is not there",
			args: args{binary: "does-not-exist"},
			want: want{report: false, isNotExist: true, errHasPath: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep, err := Verify(tt.args.binary, &fakeFetcher{})

			got := want{report: rep != nil}
			if err != nil {
				got.isNotExist = errors.Is(err, fs.ErrNotExist)
				got.errHasPath = strings.Contains(err.Error(), tt.args.binary)
			}

			assert.Equal(t, tt.want, got)
		})
	}
}
