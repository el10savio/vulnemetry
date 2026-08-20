package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore/symbol"
)

func testPrefix(name string) (string, bool) {
	best := ""
	for _, m := range []string{
		"golang.org/x/text",
		"gopkg.in/yaml.v2",
		"gopkg.in/yaml.v3",
		"github.com/tidwall/gjson",
		"github.com/valyala/fasthttp",
	} {
		if strings.HasPrefix(name, m) && len(m) > len(best) {
			best = m
		}
	}
	return best, best != ""
}

func TestSitesAreWellFormed(t *testing.T) {
	type args struct {
		sites []Site
	}
	type want struct {
		sites           int
		everyHasName    bool
		everyHasShape   bool
		everyHasSymbol  bool
		everyHasCall    bool
		distinctNames   int
		distinctSymbols int
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the catalogue as declared",
			args: args{sites: Sites()},
			want: want{
				sites:           len(Sites()),
				everyHasName:    true,
				everyHasShape:   true,
				everyHasSymbol:  true,
				everyHasCall:    true,
				distinctNames:   len(Sites()),
				distinctSymbols: len(Sites()),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NotEmpty(t, tt.args.sites)

			names := map[string]bool{}
			symbols := map[string]bool{}

			got := want{
				sites:          len(tt.args.sites),
				everyHasName:   true,
				everyHasShape:  true,
				everyHasSymbol: true,
				everyHasCall:   true,
			}
			for _, s := range tt.args.sites {
				if s.Name == "" {
					got.everyHasName = false
				}
				if s.Shape == "" {
					got.everyHasShape = false
				}
				if s.Symbol == "" {
					got.everyHasSymbol = false
				}
				if s.Call == nil {
					got.everyHasCall = false
				}
				names[s.Name] = true
				symbols[s.Symbol] = true
			}
			got.distinctNames, got.distinctSymbols = len(names), len(symbols)

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDeclaredSymbolsAreThemselvesCanonical(t *testing.T) {
	type args struct {
		symbol string
	}
	type want struct {
		splits      bool
		canonical   string
		matchesSelf bool
	}

	tests := make([]struct {
		name string
		args args
		want want
	}, 0, len(Sites()))

	for _, s := range Sites() {
		tests = append(tests, struct {
			name string
			args args
			want want
		}{
			name: s.Name,
			args: args{symbol: s.Symbol},
			want: want{splits: true, canonical: s.Symbol, matchesSelf: true},
		})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkg, sym, ok := symbol.Split(tt.args.symbol, testPrefix)

			got := want{splits: ok}
			if ok {
				canonical, canonicalOK := symbol.Canonical(pkg, sym)
				if canonicalOK {
					got.canonical = canonical
					got.matchesSelf = canonical == tt.args.symbol
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDeclaredSymbolsMatchTheOSVRendering(t *testing.T) {
	type args struct {
		siteName string
		osvPkg   string
		osvName  string
	}
	type want struct {
		declared     bool
		siteSymbol   string
		osvRendering string
	}

	byName := map[string]Site{}
	for _, s := range Sites() {
		byName[s.Name] = s
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "plain-package-function",
			args: args{
				siteName: "plain-package-function",
				osvPkg:   "golang.org/x/text/language", osvName: "Parse"},
			want: want{
				declared:     true,
				siteSymbol:   "golang.org/x/text/language.Parse",
				osvRendering: "golang.org/x/text/language.Parse",
			},
		},
		{
			name: "pointer-receiver-and-escaped-module-path",
			args: args{
				siteName: "pointer-receiver-and-escaped-module-path",
				osvPkg:   "gopkg.in/yaml.v2", osvName: "Decoder.Decode"},
			want: want{
				declared:     true,
				siteSymbol:   "gopkg.in/yaml.v2.Decoder.Decode",
				osvRendering: "gopkg.in/yaml.v2.Decoder.Decode",
			},
		},
		{
			name: "value-receiver",
			args: args{
				siteName: "value-receiver",
				osvPkg:   "github.com/tidwall/gjson", osvName: "Result.Get"},
			want: want{
				declared:     true,
				siteSymbol:   "github.com/tidwall/gjson.Result.Get",
				osvRendering: "github.com/tidwall/gjson.Result.Get",
			},
		},
		{
			name: "nested-package-path",
			args: args{
				siteName: "nested-package-path",
				osvPkg:   "golang.org/x/text/unicode/norm", osvName: "Form.Append"},
			want: want{
				declared:     true,
				siteSymbol:   "golang.org/x/text/unicode/norm.Form.Append",
				osvRendering: "golang.org/x/text/unicode/norm.Form.Append",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			site, ok := byName[tt.args.siteName]

			got := want{
				declared:     ok,
				siteSymbol:   site.Symbol,
				osvRendering: symbol.FromOSV(tt.args.osvPkg, tt.args.osvName),
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCatalogueCoversEveryHardShape(t *testing.T) {
	type args struct {
		shape  string
		symbol string
	}
	type want struct {
		covered bool
	}

	symbols := map[string]bool{}
	for _, s := range Sites() {
		symbols[s.Symbol] = true
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "no receiver",
			args: args{shape: "no receiver", symbol: "golang.org/x/text/language.Parse"},
			want: want{covered: true},
		},
		{
			name: "pointer receiver plus an escaped module path",
			args: args{
				shape:  "pointer receiver plus an escaped module path",
				symbol: "gopkg.in/yaml.v2.Decoder.Decode"},
			want: want{covered: true},
		},
		{
			name: "value receiver",
			args: args{shape: "value receiver", symbol: "github.com/tidwall/gjson.Result.Get"},
			want: want{covered: true},
		},
		{
			name: "package nested well below its module",
			args: args{
				shape:  "package nested well below its module",
				symbol: "golang.org/x/text/unicode/norm.Form.Append"},
			want: want{covered: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{covered: symbols[tt.args.symbol]})
		})
	}
}

func TestEverySiteCallRuns(t *testing.T) {
	type args struct {
		site Site
	}
	type want struct {
		panicked bool
	}

	tests := make([]struct {
		name string
		args args
		want want
	}, 0, len(Sites()))

	for _, s := range Sites() {
		tests = append(tests, struct {
			name string
			args args
			want want
		}{
			name: s.Name,
			args: args{site: s},
			want: want{panicked: false},
		})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got want

			func() {
				defer func() {
					if recover() != nil {
						got.panicked = true
					}
				}()
				tt.args.site.Call()
			}()

			assert.Equal(t, tt.want, got)
		})
	}
}
