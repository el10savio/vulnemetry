package linetable

import (
	"sort"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const receivers = `package yaml

func Unmarshal(in []byte, out any) error { return nil }

type Decoder struct{}

func (d *Decoder) Decode(v any) error {
	return nil
}

type Result struct{}

func (r Result) Get(path string) Result {
	return r
}

type Map[K comparable, V any] struct{}

func (m Map[K, V]) Load(k K) (V, bool) {
	var zero V
	return zero, false
}

type Box[T any] struct{}

func (b Box[T]) Unwrap() T {
	var zero T
	return zero
}

func _() {}
`

func file(src string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(src)} }

func symbolsIn(idx Index, path string) []string {
	var out []string
	for _, e := range idx[path] {
		out = append(out, e.Symbol)
	}
	sort.Strings(out)
	return out
}

func TestFromFSDerivesCanonicalSymbols(t *testing.T) {
	type args struct {
		fsys fstest.MapFS
		root string
	}
	type want struct {
		symbols []string
		skipped int
		err     string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "receivers, generics and the blank identifier",
			args: args{fsys: fstest.MapFS{"yaml.go": file(receivers)}, root: "."},
			want: want{symbols: []string{
				"Box.Unwrap", "Decoder.Decode", "Map.Load", "Result.Get", "Unmarshal",
			}},
		},
		{
			name: "a body-less declaration is not indexed",
			args: args{
				fsys: fstest.MapFS{"asm.go": file(
					"package p\n\nfunc Add(x, y uint64) uint64\n\nfunc Real() {}\n")},
				root: "."},
			want: want{symbols: []string{"Real"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idx, skipped, err := FromFS(tt.args.fsys, tt.args.root)

			var got want
			got.skipped = skipped
			if err != nil {
				got.err = err.Error()
			}
			for path := range idx {
				got.symbols = append(got.symbols, symbolsIn(idx, path)...)
			}
			sort.Strings(got.symbols)

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLookupFindsTheContainingDeclaration(t *testing.T) {
	type args struct {
		path string
		line int
	}
	type want struct {
		symbol string
		ok     bool
	}

	const src = `package p

func First() {
	println(1)
}

func Second() {
	println(2)
}
`
	idx, _, err := FromFS(fstest.MapFS{"p.go": file(src)}, ".")
	require.NoError(t, err)

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the declaration line itself",
			args: args{path: "p.go", line: 3},
			want: want{symbol: "First", ok: true},
		},
		{
			name: "inside the body",
			args: args{path: "p.go", line: 4},
			want: want{symbol: "First", ok: true},
		},
		{
			name: "the closing brace",
			args: args{path: "p.go", line: 5},
			want: want{symbol: "First", ok: true},
		},
		{
			name: "the blank line between declarations",
			args: args{path: "p.go", line: 6},
			want: want{ok: false},
		},
		{
			name: "the second declaration",
			args: args{path: "p.go", line: 7},
			want: want{symbol: "Second", ok: true},
		},
		{
			name: "past the end of the file",
			args: args{path: "p.go", line: 99},
			want: want{ok: false},
		},
		{
			name: "before the first declaration",
			args: args{path: "p.go", line: 1},
			want: want{ok: false},
		},
		{
			name: "a file that was never indexed",
			args: args{path: "nope.go", line: 1},
			want: want{ok: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, ok := idx.Lookup(tt.args.path, tt.args.line)
			assert.Equal(t, tt.want, want{symbol: e.Symbol, ok: ok})
		})
	}
}

func TestPackageIsRelativeToTheRoot(t *testing.T) {
	type args struct {
		fsys fstest.MapFS
		root string
	}
	type want struct {
		packagesByFile map[string]string
		skipped        int
		symbols        int
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "nested packages, with test, vendor and testdata trees excluded",
			args: args{root: ".", fsys: fstest.MapFS{
				"root.go":            file("package p\n\nfunc A() {}\n"),
				"nested/deep/d.go":   file("package d\n\nfunc B() {}\n"),
				"testdata/skip.go":   file("package x\n\nfunc C() {}\n"),
				"vendor/other/v.go":  file("package v\n\nfunc D() {}\n"),
				"pkg/pkg_test.go":    file("package p\n\nfunc TestE(t any) {}\n"),
				"pkg/unparseable.go": file("package p\n\nfunc {{{\n"),
			}},
			want: want{
				packagesByFile: map[string]string{
					"root.go":          ".",
					"nested/deep/d.go": "nested/deep",
				},
				skipped: 1,
				symbols: 2,
			},
		},
		{
			name: "an unparseable file is counted rather than fatal",
			args: args{root: ".", fsys: fstest.MapFS{
				"good.go": file("package p\n\nfunc A() {}\n"),
				"bad.go":  file("package p\n\nfunc {{{\n"),
			}},
			want: want{
				packagesByFile: map[string]string{"good.go": "."},
				skipped:        1,
				symbols:        1,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idx, skipped, err := FromFS(tt.args.fsys, tt.args.root)
			require.NoError(t, err)

			got := want{
				packagesByFile: map[string]string{},
				skipped:        skipped,
				symbols:        idx.Symbols(),
			}
			for path, exts := range idx {
				require.NotEmpty(t, exts)
				got.packagesByFile[path] = exts[0].Package
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestExtentsWithinAFileAreDisjointAndSorted(t *testing.T) {
	type args struct {
		fsys fstest.MapFS
		root string
	}
	type want struct {
		indexed  bool
		disjoint bool
		sorted   bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a file of methods, functions and generics",
			args: args{fsys: fstest.MapFS{"p.go": file(receivers)}, root: "."},
			want: want{indexed: true, disjoint: true, sorted: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idx, _, err := FromFS(tt.args.fsys, tt.args.root)
			require.NoError(t, err)

			exts := idx["p.go"]
			got := want{indexed: len(exts) > 0, disjoint: true, sorted: true}
			for i := 1; i < len(exts); i++ {
				if exts[i-1].End >= exts[i].Start {
					got.disjoint = false
				}
				if exts[i-1].Start > exts[i].Start {
					got.sorted = false
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}
