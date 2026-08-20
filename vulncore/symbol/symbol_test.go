package symbol

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testModules = []string{
	"golang.org/x/text",
	"gopkg.in/yaml.v2",
	"github.com/tidwall/gjson",
	"github.com/el10savio/vulnemetry",
	"github.com/a/b",
}

func testPrefix(name string) (string, bool) {
	best := ""
	for _, m := range testModules {
		if strings.HasPrefix(name, m) && len(m) > len(best) {
			best = m
		}
	}
	return best, best != ""
}

func canonicalize(t *testing.T, pprofName string) (string, bool) {
	t.Helper()
	pkg, sym, ok := Split(pprofName, testPrefix)
	if !ok {
		return "", false
	}
	return Canonical(pkg, sym)
}

func TestCanonicalFromPprof(t *testing.T) {
	type args struct {
		pprof string
	}
	type want struct {
		canonical string
		ok        bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "plain function in a sub-package",
			args: args{pprof: "golang.org/x/text/language.Parse"},
			want: want{canonical: "golang.org/x/text/language.Parse", ok: true},
		},
		{
			name: "plain function in a module root package",
			args: args{pprof: "gopkg.in/yaml.v2.Unmarshal"},
			want: want{canonical: "gopkg.in/yaml.v2.Unmarshal", ok: true},
		},
		{
			name: "escaped dotted module path with pointer receiver",
			args: args{pprof: "gopkg.in/yaml%2ev2.(*Decoder).Decode"},
			want: want{canonical: "gopkg.in/yaml.v2.Decoder.Decode", ok: true},
		},
		{
			name: "unescaped dotted module path with pointer receiver",
			args: args{pprof: "gopkg.in/yaml.v2.(*Decoder).Decode"},
			want: want{canonical: "gopkg.in/yaml.v2.Decoder.Decode", ok: true},
		},
		{
			name: "escaped dotted path for a module not in the index",
			args: args{pprof: "example.com/pkg/v2%2e1.Do"},
			want: want{canonical: "example.com/pkg/v2.1.Do", ok: true},
		},
		{
			name: "value receiver",
			args: args{pprof: "github.com/tidwall/gjson.Result.Get"},
			want: want{canonical: "github.com/tidwall/gjson.Result.Get", ok: true},
		},
		{
			name: "nested sub-package",
			args: args{pprof: "golang.org/x/text/unicode/norm.Form.Append"},
			want: want{canonical: "golang.org/x/text/unicode/norm.Form.Append", ok: true},
		},
		{
			name: "stdlib pointer receiver",
			args: args{pprof: "net/http.(*Transport).roundTrip"},
			want: want{canonical: "net/http.Transport.roundTrip", ok: true},
		},
		{
			name: "stdlib top-level package",
			args: args{pprof: "runtime.mallocgc"},
			want: want{canonical: "runtime.mallocgc", ok: true},
		},
		{
			name: "closure attributed to its enclosing method",
			args: args{pprof: "gopkg.in/yaml.v2.(*parser).parse.func1"},
			want: want{canonical: "gopkg.in/yaml.v2.parser.parse", ok: true},
		},
		{
			name: "nested closure",
			args: args{pprof: "golang.org/x/text/language.Parse.func1.2"},
			want: want{canonical: "golang.org/x/text/language.Parse", ok: true},
		},
		{
			name: "generic instantiation on the receiver",
			args: args{pprof: "github.com/tidwall/gjson.Map[go.shape.string,go.shape.int].Get"},
			want: want{canonical: "github.com/tidwall/gjson.Map.Get", ok: true},
		},
		{
			name: "generic instantiation with nested brackets",
			args: args{pprof: "github.com/tidwall/gjson.Do[go.shape.[]uint8]"},
			want: want{canonical: "github.com/tidwall/gjson.Do", ok: true},
		},
		{
			name: "method value wrapper",
			args: args{pprof: "gopkg.in/yaml.v2.(*Decoder).Decode-fm"},
			want: want{canonical: "gopkg.in/yaml.v2.Decoder.Decode", ok: true},
		},
		{
			name: "defer wrapper",
			args: args{pprof: "gopkg.in/yaml.v2.Unmarshal.deferwrap1"},
			want: want{canonical: "gopkg.in/yaml.v2.Unmarshal", ok: true},
		},
		{
			name: "go statement wrapper",
			args: args{pprof: "golang.org/x/text/language.Parse.gowrap1"},
			want: want{canonical: "golang.org/x/text/language.Parse", ok: true},
		},
		{
			name: "module prefix that is not on a path boundary",
			args: args{pprof: "github.com/a/bcd.F"},
			want: want{canonical: "github.com/a/bcd.F", ok: true},
		},
		{
			name: "package-level variable initializer is dropped",
			args: args{pprof: "gopkg.in/yaml.v2.glob..func1"},
			want: want{ok: false},
		},
		{
			name: "package init is dropped",
			args: args{pprof: "gopkg.in/yaml.v2.init.0"},
			want: want{ok: false},
		},
		{
			name: "generated type equality is dropped",
			args: args{pprof: "type:.eq.[3]interface {}"},
			want: want{ok: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			canonical, ok := canonicalize(t, tt.args.pprof)
			assert.Equal(t, tt.want, want{canonical: canonical, ok: ok})
		})
	}
}

func TestBothSidesAgree(t *testing.T) {
	type args struct {
		pprof   string
		osvPkg  string
		osvName string
	}
	type want struct {
		fromExec string
		fromOSV  string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "GO-2021-0113 golang.org/x/text",
			args: args{
				pprof:  "golang.org/x/text/language.Parse",
				osvPkg: "golang.org/x/text/language", osvName: "Parse"},
			want: want{
				fromExec: "golang.org/x/text/language.Parse",
				fromOSV:  "golang.org/x/text/language.Parse"},
		},
		{
			name: "GO-2021-0061 gopkg.in/yaml.v2 pointer receiver",
			args: args{
				pprof:  "gopkg.in/yaml%2ev2.(*Decoder).Decode",
				osvPkg: "gopkg.in/yaml.v2", osvName: "Decoder.Decode"},
			want: want{
				fromExec: "gopkg.in/yaml.v2.Decoder.Decode",
				fromOSV:  "gopkg.in/yaml.v2.Decoder.Decode"},
		},
		{
			name: "GO-2021-0059 github.com/tidwall/gjson value receiver",
			args: args{
				pprof:  "github.com/tidwall/gjson.Result.Get",
				osvPkg: "github.com/tidwall/gjson", osvName: "Result.Get"},
			want: want{
				fromExec: "github.com/tidwall/gjson.Result.Get",
				fromOSV:  "github.com/tidwall/gjson.Result.Get"},
		},
		{
			name: "GO-2026-5970 golang.org/x/text nested package",
			args: args{
				pprof:  "golang.org/x/text/unicode/norm.Form.Append",
				osvPkg: "golang.org/x/text/unicode/norm", osvName: "Form.Append"},
			want: want{
				fromExec: "golang.org/x/text/unicode/norm.Form.Append",
				fromOSV:  "golang.org/x/text/unicode/norm.Form.Append"},
		},
		{
			name: "GO-2024-2687 stdlib",
			args: args{
				pprof:  "net/http.(*Transport).RoundTrip",
				osvPkg: "net/http", osvName: "Transport.RoundTrip"},
			want: want{
				fromExec: "net/http.Transport.RoundTrip",
				fromOSV:  "net/http.Transport.RoundTrip"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec, ok := canonicalize(t, tt.args.pprof)
			require.True(t, ok)

			assert.Equal(t, tt.want, want{
				fromExec: exec,
				fromOSV:  FromOSV(tt.args.osvPkg, tt.args.osvName),
			})
		})
	}
}

func TestSplit(t *testing.T) {
	type args struct {
		name string
	}
	type want struct {
		pkgPath string
		symbol  string
		ok      bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "module root package, resolved through the module index",
			args: args{name: "gopkg.in/yaml.v2.Unmarshal"},
			want: want{pkgPath: "gopkg.in/yaml.v2", symbol: "Unmarshal", ok: true},
		},
		{
			name: "sub-package under an indexed module",
			args: args{name: "golang.org/x/text/language.Parse"},
			want: want{pkgPath: "golang.org/x/text/language", symbol: "Parse", ok: true},
		},
		{
			name: "deeply nested sub-package",
			args: args{name: "golang.org/x/text/unicode/norm.Form.Append"},
			want: want{pkgPath: "golang.org/x/text/unicode/norm", symbol: "Form.Append", ok: true},
		},
		{
			name: "escaped dot in a sub-package path is decoded after the split",
			args: args{name: "example.com/pkg/v2%2e1.Do"},
			want: want{pkgPath: "example.com/pkg/v2.1", symbol: "Do", ok: true},
		},
		{
			name: "stdlib package with no slash",
			args: args{name: "runtime.mallocgc"},
			want: want{pkgPath: "runtime", symbol: "mallocgc", ok: true},
		},
		{
			name: "type arguments containing a package-qualified type",
			args: args{name: "example.com/observ.put[go.shape.struct { Key go.opentelemetry.io/otel/attribute.Key }]"},
			want: want{
				pkgPath: "example.com/observ",
				symbol:  "put[go.shape.struct { Key go.opentelemetry.io/otel/attribute.Key }]",
				ok:      true},
		},
		{
			name: "type arguments containing a slash but no dot",
			args: args{name: "example.com/pkg.Do[go.shape.[]uint8]"},
			want: want{pkgPath: "example.com/pkg", symbol: "Do[go.shape.[]uint8]", ok: true},
		},
		{
			name: "stdlib package with a slash",
			args: args{name: "net/http.(*Transport).RoundTrip"},
			want: want{pkgPath: "net/http", symbol: "(*Transport).RoundTrip", ok: true},
		},
		{
			name: "module prefix that is not on a path boundary falls through",
			args: args{name: "github.com/a/bcd.F"},
			want: want{pkgPath: "github.com/a/bcd", symbol: "F", ok: true},
		},
		{
			name: "a bare module path falls through to the syntactic split",
			args: args{name: "gopkg.in/yaml.v2"},
			want: want{pkgPath: "gopkg.in/yaml", symbol: "v2", ok: true},
		},
		{
			name: "module path followed by only a dot",
			args: args{name: "gopkg.in/yaml.v2."},
			want: want{pkgPath: "gopkg.in/yaml.v2", symbol: "", ok: false},
		},
		{
			name: "no dot anywhere means no boundary",
			args: args{name: "mainpackage"},
			want: want{ok: false},
		},
		{
			name: "a path with slashes but no dot after the last one",
			args: args{name: "golang.org/x/text/language"},
			want: want{ok: false},
		},
		{
			name: "an empty name",
			args: args{name: ""},
			want: want{ok: false},
		},
		{
			name: "a trailing dot with no module match",
			args: args{name: "example.com/thing."},
			want: want{pkgPath: "example.com/thing", symbol: "", ok: false},
		},
		{
			name: "a leading dot yields an empty package path",
			args: args{name: ".a"},
			want: want{pkgPath: "", symbol: "a", ok: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkgPath, symbol, ok := Split(tt.args.name, testPrefix)
			assert.Equal(t, tt.want, want{pkgPath: pkgPath, symbol: symbol, ok: ok})
		})
	}
}

func TestNormalize(t *testing.T) {
	type args struct {
		symbol string
	}
	type want struct {
		normalized string
		ok         bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a plain function is unchanged",
			args: args{symbol: "Parse"},
			want: want{normalized: "Parse", ok: true},
		},
		{
			name: "a value receiver is unchanged",
			args: args{symbol: "Result.Get"},
			want: want{normalized: "Result.Get", ok: true},
		},
		{
			name: "a pointer receiver loses its parentheses and star",
			args: args{symbol: "(*Decoder).Decode"},
			want: want{normalized: "Decoder.Decode", ok: true},
		},
		{
			name: "a parenthesized value receiver loses its parentheses",
			args: args{symbol: "(Decoder).Decode"},
			want: want{normalized: "Decoder.Decode", ok: true},
		},
		{
			name: "a generic instantiation is reduced to the declared name",
			args: args{symbol: "Map[go.shape.string].Get"},
			want: want{normalized: "Map.Get", ok: true},
		},
		{
			name: "nested type arguments are removed whole",
			args: args{symbol: "Do[go.shape.[]uint8]"},
			want: want{normalized: "Do", ok: true},
		},
		{
			name: "a lifted closure is attributed to its enclosing function",
			args: args{symbol: "parse.func1"},
			want: want{normalized: "parse", ok: true},
		},
		{
			name: "a nested closure index is stripped too",
			args: args{symbol: "Parse.func1.2"},
			want: want{normalized: "Parse", ok: true},
		},
		{
			name: "a deferwrap is attributed to its function",
			args: args{symbol: "Unmarshal.deferwrap1"},
			want: want{normalized: "Unmarshal", ok: true},
		},
		{
			name: "a gowrap is attributed to its function",
			args: args{symbol: "Parse.gowrap1"},
			want: want{normalized: "Parse", ok: true},
		},
		{
			name: "a method-value wrapper is attributed to the method",
			args: args{symbol: "(*Decoder).Decode-fm"},
			want: want{normalized: "Decoder.Decode", ok: true},
		},
		{
			name: "closure inside a pointer-receiver method",
			args: args{symbol: "(*parser).parse.func1"},
			want: want{normalized: "parser.parse", ok: true},
		},
		{
			name: "a range-over-func body is attributed to its function",
			args: args{symbol: "(*hostIDReaderDarwin).read-range1"},
			want: want{normalized: "hostIDReaderDarwin.read", ok: true},
		},
		{
			name: "a range body on a plain function",
			args: args{symbol: "Walk-range2"},
			want: want{normalized: "Walk", ok: true},
		},
		{
			name: "a -range suffix with no index is left alone",
			args: args{symbol: "Compute-range"},
			want: want{normalized: "Compute-range", ok: true},
		},
		{
			name: "a package-level variable initializer is dropped",
			args: args{symbol: "glob..func1"},
			want: want{ok: false},
		},
		{
			name: "an init function is dropped",
			args: args{symbol: "init.0"},
			want: want{ok: false},
		},
		{
			name: "a bare init is dropped",
			args: args{symbol: "init"},
			want: want{ok: false},
		},
		{
			name: "a generated type method is dropped",
			args: args{symbol: "type:.eq.[3]interface {}"},
			want: want{ok: false},
		},
		{
			name: "the write barrier is dropped",
			args: args{symbol: "gcWriteBarrier"},
			want: want{ok: false},
		},
		{
			name: "an empty symbol is dropped",
			args: args{symbol: ""},
			want: want{ok: false},
		},
		{
			name: "a symbol that is only a closure marker is dropped",
			args: args{symbol: "func1"},
			want: want{ok: false},
		},
		{
			name: "a symbol that is only digits is dropped",
			args: args{symbol: "2"},
			want: want{ok: false},
		},
		{
			name: "an empty dot-component is dropped",
			args: args{symbol: "A..B"},
			want: want{ok: false},
		},
		{
			name: "only one method-value wrapper suffix is stripped per pass",
			args: args{symbol: "(*T).M-fm-fm"},
			want: want{normalized: "T.M-fm", ok: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			normalized, ok := Normalize(tt.args.symbol)
			assert.Equal(t, tt.want, want{normalized: normalized, ok: ok})
		})
	}
}

func TestNormalizeIsStableForEmittableNames(t *testing.T) {
	type args struct {
		symbol string
	}
	type want struct {
		once  string
		twice string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a plain function",
			args: args{symbol: "Parse"},
			want: want{once: "Parse", twice: "Parse"},
		},
		{
			name: "a value receiver",
			args: args{symbol: "Result.Get"},
			want: want{once: "Result.Get", twice: "Result.Get"},
		},
		{
			name: "a pointer receiver",
			args: args{symbol: "(*Decoder).Decode"},
			want: want{once: "Decoder.Decode", twice: "Decoder.Decode"},
		},
		{
			name: "a method-value wrapper",
			args: args{symbol: "(*Decoder).Decode-fm"},
			want: want{once: "Decoder.Decode", twice: "Decoder.Decode"},
		},
		{
			name: "a closure inside a pointer-receiver method",
			args: args{symbol: "(*parser).parse.func1"},
			want: want{once: "parser.parse", twice: "parser.parse"},
		},
		{
			name: "a nested closure index",
			args: args{symbol: "Parse.func1.2"},
			want: want{once: "Parse", twice: "Parse"},
		},
		{
			name: "a defer wrapper",
			args: args{symbol: "Unmarshal.deferwrap1"},
			want: want{once: "Unmarshal", twice: "Unmarshal"},
		},
		{
			name: "a go-statement wrapper",
			args: args{symbol: "Parse.gowrap1"},
			want: want{once: "Parse", twice: "Parse"},
		},
		{
			name: "a generic instantiation on the receiver",
			args: args{symbol: "Map[go.shape.string,go.shape.int].Get"},
			want: want{once: "Map.Get", twice: "Map.Get"},
		},
		{
			name: "a generic instantiation with nested brackets",
			args: args{symbol: "Do[go.shape.[]uint8]"},
			want: want{once: "Do", twice: "Do"},
		},
		{
			name: "an unexported helper with underscores",
			args: args{symbol: "yaml_parser_fetch_more_tokens"},
			want: want{once: "yaml_parser_fetch_more_tokens", twice: "yaml_parser_fetch_more_tokens"},
		},
		{
			name: "an unexported method",
			args: args{symbol: "Transport.roundTrip"},
			want: want{once: "Transport.roundTrip", twice: "Transport.roundTrip"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			once, ok := Normalize(tt.args.symbol)
			require.True(t, ok)

			twice, ok := Normalize(once)
			require.True(t, ok)

			assert.Equal(t, tt.want, want{once: once, twice: twice})
		})
	}
}

func TestCanonical(t *testing.T) {
	type args struct {
		pkgPath string
		symbol  string
	}
	type want struct {
		canonical string
		ok        bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an ordinary function",
			args: args{pkgPath: "net/http", symbol: "Get"},
			want: want{canonical: "net/http.Get", ok: true},
		},
		{
			name: "a pointer-receiver method",
			args: args{pkgPath: "net/http", symbol: "(*Transport).RoundTrip"},
			want: want{canonical: "net/http.Transport.RoundTrip", ok: true},
		},
		{
			name: "an empty package path is rejected",
			args: args{pkgPath: "", symbol: "Get"},
			want: want{ok: false},
		},
		{
			name: "a type-descriptor package is rejected",
			args: args{pkgPath: "type:", symbol: "eq"},
			want: want{ok: false},
		},
		{
			name: "a type-descriptor prefix is rejected",
			args: args{pkgPath: "type:.eq", symbol: "x"},
			want: want{ok: false},
		},
		{
			name: "a synthetic symbol is rejected",
			args: args{pkgPath: "net/http", symbol: "init"},
			want: want{ok: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			canonical, ok := Canonical(tt.args.pkgPath, tt.args.symbol)
			assert.Equal(t, tt.want, want{canonical: canonical, ok: ok})
		})
	}
}

func TestFromOSV(t *testing.T) {
	type args struct {
		pkg    string
		symbol string
	}
	type want struct {
		canonical string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "plain function",
			args: args{pkg: "golang.org/x/text/language", symbol: "Parse"},
			want: want{canonical: "golang.org/x/text/language.Parse"},
		},
		{
			name: "method written with its receiver",
			args: args{pkg: "gopkg.in/yaml.v2", symbol: "Decoder.Decode"},
			want: want{canonical: "gopkg.in/yaml.v2.Decoder.Decode"},
		},
		{
			name: "unexported helper",
			args: args{pkg: "gopkg.in/yaml.v2", symbol: "yaml_parser_fetch_more_tokens"},
			want: want{canonical: "gopkg.in/yaml.v2.yaml_parser_fetch_more_tokens"},
		},
		{
			name: "stdlib",
			args: args{pkg: "net/http", symbol: "Transport.RoundTrip"},
			want: want{canonical: "net/http.Transport.RoundTrip"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{
				canonical: FromOSV(tt.args.pkg, tt.args.symbol),
			})
		})
	}
}

func TestStripBrackets(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		stripped string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "no brackets", args: args{in: "Map"}, want: want{stripped: "Map"}},
		{name: "a single type argument", args: args{in: "Map[go.shape.string]"}, want: want{stripped: "Map"}},
		{name: "several type arguments", args: args{in: "Map[go.shape.string,go.shape.int]"}, want: want{stripped: "Map"}},
		{name: "nested brackets are removed whole", args: args{in: "Do[go.shape.[]uint8]"}, want: want{stripped: "Do"}},
		{name: "two bracketed sections", args: args{in: "A[T].B[U]"}, want: want{stripped: "A.B"}},
		{name: "a dot inside the type argument does not survive", args: args{in: "F[go.shape.string]"}, want: want{stripped: "F"}},
		{name: "an unterminated bracket swallows the rest", args: args{in: "F[go.shape"}, want: want{stripped: "F"}},
		{name: "with no opening bracket the string is returned as-is", args: args{in: "F]G"}, want: want{stripped: "F]G"}},
		{name: "an extra closing bracket does not unbalance the scan", args: args{in: "F[T]]G"}, want: want{stripped: "FG"}},
		{name: "empty input", args: args{in: ""}, want: want{stripped: ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{stripped: stripBrackets(tt.args.in)})
		})
	}
}

func TestUnwrapReceiver(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		unwrapped string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "a pointer receiver", args: args{in: "(*Decoder)"}, want: want{unwrapped: "Decoder"}},
		{name: "a parenthesized value receiver", args: args{in: "(Decoder)"}, want: want{unwrapped: "Decoder"}},
		{name: "a bare value receiver is untouched", args: args{in: "Result"}, want: want{unwrapped: "Result"}},
		{name: "an unbalanced opening paren is untouched", args: args{in: "(Decoder"}, want: want{unwrapped: "(Decoder"}},
		{name: "an unbalanced closing paren is untouched", args: args{in: "Decoder)"}, want: want{unwrapped: "Decoder)"}},
		{name: "empty input", args: args{in: ""}, want: want{unwrapped: ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{unwrapped: unwrapReceiver(tt.args.in)})
		})
	}
}

func TestUnescapePath(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		unescaped string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "nothing to unescape", args: args{in: "gopkg.in/yaml.v2"}, want: want{unescaped: "gopkg.in/yaml.v2"}},
		{name: "an escaped dot", args: args{in: "gopkg.in/yaml%2ev2"}, want: want{unescaped: "gopkg.in/yaml.v2"}},
		{name: "several escapes", args: args{in: "a%2eb%2ec"}, want: want{unescaped: "a.b.c"}},
		{name: "uppercase hex", args: args{in: "a%2Eb"}, want: want{unescaped: "a.b"}},
		{name: "an escaped percent", args: args{in: "a%25b"}, want: want{unescaped: "a%b"}},
		{name: "a truncated escape is left as written", args: args{in: "a%2"}, want: want{unescaped: "a%2"}},
		{name: "a lone trailing percent is left as written", args: args{in: "a%"}, want: want{unescaped: "a%"}},
		{name: "invalid hex digits are left as written", args: args{in: "a%zzb"}, want: want{unescaped: "a%zzb"}},
		{name: "a half-valid escape is left as written", args: args{in: "a%2zb"}, want: want{unescaped: "a%2zb"}},
		{name: "empty input", args: args{in: ""}, want: want{unescaped: ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{unescaped: unescapePath(tt.args.in)})
		})
	}
}

func TestUnhex(t *testing.T) {
	type args struct {
		c byte
	}
	type want struct {
		value byte
		ok    bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "digit zero", args: args{c: '0'}, want: want{value: 0, ok: true}},
		{name: "digit nine", args: args{c: '9'}, want: want{value: 9, ok: true}},
		{name: "lowercase a", args: args{c: 'a'}, want: want{value: 10, ok: true}},
		{name: "lowercase f", args: args{c: 'f'}, want: want{value: 15, ok: true}},
		{name: "uppercase A", args: args{c: 'A'}, want: want{value: 10, ok: true}},
		{name: "uppercase F", args: args{c: 'F'}, want: want{value: 15, ok: true}},
		{name: "g is past f", args: args{c: 'g'}, want: want{ok: false}},
		{name: "G is past F", args: args{c: 'G'}, want: want{ok: false}},
		{name: "a slash is below zero", args: args{c: '/'}, want: want{ok: false}},
		{name: "a colon is above nine", args: args{c: ':'}, want: want{ok: false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value, ok := unhex(tt.args.c)
			assert.Equal(t, tt.want, want{value: value, ok: ok})
		})
	}
}

func TestIsSyntheticSuffix(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		synthetic bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "a lifted closure", args: args{in: "func1"}, want: want{synthetic: true}},
		{name: "a double-digit closure", args: args{in: "func12"}, want: want{synthetic: true}},
		{name: "a nested closure index", args: args{in: "2"}, want: want{synthetic: true}},
		{name: "a multi-digit index", args: args{in: "10"}, want: want{synthetic: true}},
		{name: "a defer wrapper", args: args{in: "deferwrap1"}, want: want{synthetic: true}},
		{name: "a go-statement wrapper", args: args{in: "gowrap2"}, want: want{synthetic: true}},
		{name: "func with no index is a real name", args: args{in: "func"}, want: want{synthetic: false}},
		{name: "a function merely starting with func", args: args{in: "funcOfMine"}, want: want{synthetic: false}},
		{name: "deferwrap with no index is a real name", args: args{in: "deferwrap"}, want: want{synthetic: false}},
		{name: "an ordinary declared name", args: args{in: "Parse"}, want: want{synthetic: false}},
		{name: "empty", args: args{in: ""}, want: want{synthetic: false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{synthetic: isSyntheticSuffix(tt.args.in)})
		})
	}
}

func TestIsSyntheticName(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		synthetic bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "a package-level variable initializer", args: args{in: "glob"}, want: want{synthetic: true}},
		{name: "an init function", args: args{in: "init"}, want: want{synthetic: true}},
		{name: "the type-descriptor marker", args: args{in: "type:"}, want: want{synthetic: true}},
		{name: "a type-descriptor with a suffix", args: args{in: "type:.eq"}, want: want{synthetic: true}},
		{name: "the write barrier", args: args{in: "gcWriteBarrier"}, want: want{synthetic: true}},
		{name: "an ordinary declared name", args: args{in: "Parse"}, want: want{synthetic: false}},
		{name: "a name merely containing init", args: args{in: "initialize"}, want: want{synthetic: false}},
		{name: "a name merely containing glob", args: args{in: "globalCache"}, want: want{synthetic: false}},
		{name: "empty", args: args{in: ""}, want: want{synthetic: false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{synthetic: isSyntheticName(tt.args.in)})
		})
	}
}

func TestAllDigits(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		allDigits bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "a single digit", args: args{in: "7"}, want: want{allDigits: true}},
		{name: "several digits", args: args{in: "1234567890"}, want: want{allDigits: true}},
		{name: "empty is not digits", args: args{in: ""}, want: want{allDigits: false}},
		{name: "letters", args: args{in: "abc"}, want: want{allDigits: false}},
		{name: "digits then a letter", args: args{in: "12a"}, want: want{allDigits: false}},
		{name: "a letter then digits", args: args{in: "a12"}, want: want{allDigits: false}},
		{name: "a signed number", args: args{in: "-1"}, want: want{allDigits: false}},
		{name: "a decimal", args: args{in: "1.0"}, want: want{allDigits: false}},
		{name: "a non-ASCII digit", args: args{in: "٣"}, want: want{allDigits: false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{allDigits: allDigits(tt.args.in)})
		})
	}
}
