package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

const govulncheckStream = `
{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck"}}
{"progress":{"message":"Scanning your code and 42 packages across 5 dependent modules"}}
{"osv":{"id":"GO-2021-0113","summary":"Out-of-bounds read"}}
{"finding":{"osv":"GO-2021-0113","trace":[
  {"module":"golang.org/x/text","version":"v0.3.6","package":"golang.org/x/text/language","function":"Parse"},
  {"module":"github.com/el10savio/vulnemetry/e2e/naming","package":"main","function":"parseLanguageTags"}
]}}
{"finding":{"osv":"GO-2020-0036","trace":[
  {"module":"gopkg.in/yaml.v2","version":"v2.2.2","package":"gopkg.in/yaml.v2","function":"Decode","receiver":"*Decoder"},
  {"module":"github.com/el10savio/vulnemetry/e2e/naming","package":"main","function":"decodeYAMLv2"}
]}}
{"finding":{"osv":"GO-2021-0059","trace":[
  {"module":"github.com/tidwall/gjson","version":"v1.6.3","package":"github.com/tidwall/gjson","function":"Get","receiver":"Result"},
  {"module":"github.com/el10savio/vulnemetry/e2e/naming","package":"main","function":"queryJSON"}
]}}
`

func TestParseGovulncheck(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		symbols []string
		err     string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a real stream yields canonical names, sorted",
			args: args{in: govulncheckStream},
			want: want{symbols: []string{
				"github.com/tidwall/gjson.Result.Get",
				"golang.org/x/text/language.Parse",
				"gopkg.in/yaml.v2.Decoder.Decode",
			}},
		},
		{
			name: "duplicates collapse and the result is sorted",
			args: args{in: `{"finding":{"osv":"GO-2","trace":[{"package":"z/pkg","function":"Zeta"}]}}
			       {"finding":{"osv":"GO-1","trace":[{"package":"a/pkg","function":"Alpha"}]}}
			       {"finding":{"osv":"GO-3","trace":[{"package":"z/pkg","function":"Zeta"}]}}
			       {"finding":{"osv":"GO-4","trace":[{"package":"a/pkg","function":"Alpha"}]}}`},
			want: want{symbols: []string{"a/pkg.Alpha", "z/pkg.Zeta"}},
		},
		{
			name: "config and progress messages carry no findings",
			args: args{in: `{"config":{"scanner_name":"govulncheck"}}
			     {"progress":{"message":"Scanning"}}`},
			want: want{symbols: []string{}},
		},
		{
			name: "a module-level finding has no symbol to compare",
			args: args{in: `{"finding":{"osv":"GO-1","trace":[
			       {"module":"golang.org/x/text","version":"v0.3.6"}]}}`},
			want: want{symbols: []string{}},
		},
		{
			name: "a package-level finding has no symbol to compare",
			args: args{in: `{"finding":{"osv":"GO-1","trace":[
			       {"module":"m","package":"m/pkg"}]}}`},
			want: want{symbols: []string{}},
		},
		{
			name: "a function with no package is dropped",
			args: args{in: `{"finding":{"osv":"GO-1","trace":[{"module":"m","function":"Parse"}]}}`},
			want: want{symbols: []string{}},
		},
		{
			name: "a finding with an empty trace is skipped",
			args: args{in: `{"finding":{"osv":"GO-1","trace":[]}}`},
			want: want{symbols: []string{}},
		},
		{
			name: "an empty stream yields nothing",
			args: args{in: ""},
			want: want{symbols: []string{}},
		},
		{
			name: "whitespace only",
			args: args{in: "   \n\n  \t "},
			want: want{symbols: []string{}},
		},
		{
			name: "truncated json",
			args: args{in: `{"finding":{"osv":`},
			want: want{err: "decode govulncheck output"},
		},
		{
			name: "not json at all",
			args: args{in: `govulncheck: no such package`},
			want: want{err: "decode govulncheck output"},
		},
		{
			name: "a good message followed by a broken one",
			args: args{in: `{"finding":{"osv":"GO-1","trace":[{"package":"a","function":"F"}]}}
			     {"finding":{"osv":`},
			want: want{err: "decode govulncheck output"},
		},
		{
			name: "a type mismatch",
			args: args{in: `{"finding":{"osv":"GO-1","trace":"not an array"}}`},
			want: want{err: "decode govulncheck output"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			symbols, err := parseGovulncheck(strings.NewReader(tt.args.in))

			got := want{symbols: symbols}
			if err != nil && strings.Contains(err.Error(), tt.want.err) {
				got.err, got.symbols = tt.want.err, nil
			} else if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestOracleSymbolName(t *testing.T) {
	type args struct {
		receiver string
		function string
	}
	type want struct {
		symbol string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a plain function has no receiver",
			args: args{receiver: "", function: "Parse"},
			want: want{symbol: "Parse"},
		},
		{
			name: "a pointer receiver loses its star",
			args: args{receiver: "*Decoder", function: "Decode"},
			want: want{symbol: "Decoder.Decode"},
		},
		{
			name: "a value receiver is joined as written",
			args: args{receiver: "Result", function: "Get"},
			want: want{symbol: "Result.Get"},
		},
		{
			name: "an unexported receiver",
			args: args{receiver: "*parser", function: "parse"},
			want: want{symbol: "parser.parse"},
		},
		{
			name: "an unexported function with no receiver",
			args: args{receiver: "", function: "yaml_parser_fetch_more_tokens"},
			want: want{symbol: "yaml_parser_fetch_more_tokens"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{
				symbol: oracleSymbolName(tt.args.receiver, tt.args.function),
			})
		})
	}
}

func TestParseGovulncheckProducesCanonicalForm(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		symbols        []string
		allAreDeclared bool
		err            string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "every rendered name matches a declared site",
			args: args{in: govulncheckStream},
			want: want{
				symbols: []string{
					"github.com/tidwall/gjson.Result.Get",
					"golang.org/x/text/language.Parse",
					"gopkg.in/yaml.v2.Decoder.Decode",
				},
				allAreDeclared: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			symbols, err := parseGovulncheck(strings.NewReader(tt.args.in))

			declared := map[string]bool{}
			for _, s := range Sites() {
				declared[s.Symbol] = true
			}

			got := want{symbols: symbols, allAreDeclared: true}
			for _, sym := range symbols {
				if !declared[sym] {
					got.allAreDeclared = false
					t.Logf("the oracle rendered %q, which no declared site claims", sym)
				}
			}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}
