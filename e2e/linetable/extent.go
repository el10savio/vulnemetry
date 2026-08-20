package linetable

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"sort"
	"strings"
)

type Extent struct {
	Symbol  string
	Package string
	Start   int
	End     int
}

type Index map[string][]Extent

func FromFS(fsys fs.FS, root string) (Index, int, error) {
	w := &walker{fsys: fsys, root: root, idx: make(Index)}

	if err := fs.WalkDir(fsys, root, w.visit); err != nil {
		return nil, w.skipped, err
	}

	return w.idx, w.skipped, nil
}

type walker struct {
	fsys    fs.FS
	root    string
	idx     Index
	skipped int
}

func (w *walker) visit(p string, d fs.DirEntry, err error) error {
	if err != nil {
		return err
	}
	if d.IsDir() {
		return w.enterDir(p, d)
	}
	if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
		return nil
	}

	src, err := fs.ReadFile(w.fsys, p)
	if err != nil {
		return fmt.Errorf("read %s: %w", p, err)
	}

	rel := relativeTo(w.root, p)
	exts, err := fromFile(rel, src)
	if err != nil {
		w.skipped++
		return nil
	}

	if len(exts) > 0 {
		w.idx[rel] = exts
	}

	return nil
}

func (w *walker) enterDir(p string, d fs.DirEntry) error {
	if name := d.Name(); p != w.root && (name == "testdata" || name == "vendor") {
		return fs.SkipDir
	}

	return nil
}

func fromFile(rel string, src []byte) ([]Extent, error) {
	fset := token.NewFileSet()

	f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}

	pkg := path.Dir(rel)

	var out []Extent
	for _, decl := range f.Decls {
		if ext, ok := extentOf(fset, pkg, decl); ok {
			out = append(out, ext)
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })

	return out, nil
}

func extentOf(fset *token.FileSet, pkg string, decl ast.Decl) (Extent, bool) {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok || fn.Body == nil {
		return Extent{}, false
	}

	sym, ok := symbolOf(fn)
	if !ok {
		return Extent{}, false
	}

	return Extent{
		Symbol:  sym,
		Package: pkg,
		Start:   fset.Position(fn.Pos()).Line,
		End:     fset.Position(fn.End()).Line,
	}, true
}

func symbolOf(fn *ast.FuncDecl) (string, bool) {
	if fn.Name == nil || fn.Name.Name == "" {
		return "", false
	}
	if fn.Name.Name == "_" {
		return "", false
	}
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name, true
	}

	recv := receiverTypeName(fn.Recv.List[0].Type)
	if recv == "" {
		return "", false
	}

	return recv + "." + fn.Name.Name, true
}

func receiverTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return receiverTypeName(t.X)
	case *ast.ParenExpr:
		return receiverTypeName(t.X)
	case *ast.IndexExpr:
		return receiverTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverTypeName(t.X)
	}

	return ""
}

func (ix Index) Lookup(file string, line int) (Extent, bool) {
	exts := ix[file]
	if len(exts) == 0 {
		return Extent{}, false
	}
	i := sort.Search(len(exts), func(i int) bool { return exts[i].Start > line }) - 1
	if i < 0 || line > exts[i].End {
		return Extent{}, false
	}

	return exts[i], true
}

func (ix Index) Symbols() int {
	n := 0
	for _, exts := range ix {
		n += len(exts)
	}

	return n
}

func relativeTo(root, p string) string {
	if root == "." || root == "" {
		return p
	}

	return strings.TrimPrefix(strings.TrimPrefix(p, root), "/")
}
