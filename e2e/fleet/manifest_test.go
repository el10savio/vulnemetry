package main

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/mod/modfile"
)

const realManifestsJSON = `[
  {
    "service": "checkout",
    "role": "storefront",
    "executed": [
      {
        "module": "golang.org/x/text",
        "version": "v0.3.6",
        "advisories": ["GO-2021-0113"],
        "reason": "locale negotiation on every order"
      }
    ],
    "dormant": [
      {
        "module": "github.com/valyala/fasthttp",
        "version": "v1.33.0",
        "advisories": ["GO-2022-0355"],
        "reason": "ops webhook, constructed but never fired; govulncheck calls it reachable"
      }
    ]
  }
]`

func TestParseManifests(t *testing.T) {
	type args struct {
		in string
	}
	type want struct {
		services []string
		roles    []string
		rare     []bool
		executed []Claim
		dormant  []Claim
		err      string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the full contract a real program is held to",
			args: args{in: realManifestsJSON},
			want: want{
				services: []string{"checkout"}, roles: []string{"storefront"},
				rare: []bool{false},
				executed: []Claim{{
					Module: "golang.org/x/text", Version: "v0.3.6",
					Advisories: []string{"GO-2021-0113"},
					Reason:     "locale negotiation on every order",
				}},
				dormant: []Claim{{
					Module: "github.com/valyala/fasthttp", Version: "v1.33.0",
					Advisories: []string{"GO-2022-0355"},
					Reason: "ops webhook, constructed but never fired; " +
						"govulncheck calls it reachable",
				}},
			},
		},
		{
			name: "a rare program",
			args: args{in: `[{"service": "reporting-rare", "rare": true,
			      "executed": [{"module": "github.com/tidwall/gjson",
			                    "advisories": ["GO-2021-0059"]}]}]`},
			want: want{
				services: []string{"reporting-rare"}, roles: []string{""},
				rare: []bool{true},
				executed: []Claim{{
					Module:     "github.com/tidwall/gjson",
					Advisories: []string{"GO-2021-0059"},
				}},
			},
		},
		{
			name: "several programs are kept in declaration order",
			args: args{in: `[{"service": "checkout"}, {"service": "cart"}]`},
			want: want{
				services: []string{"checkout", "cart"},
				roles:    []string{"", ""},
				rare:     []bool{false, false},
			},
		},
		{
			name: "a manifest with no dormant claims",
			args: args{in: `[{"service": "svc", "executed": [{"advisories": ["GO-1"]}]}]`},
			want: want{
				services: []string{"svc"}, roles: []string{""}, rare: []bool{false},
				executed: []Claim{{Advisories: []string{"GO-1"}}},
			},
		},
		{
			name: "a manifest with no service name is rejected",
			args: args{in: `[{"role": "storefront", "executed": []}]`},
			want: want{err: "declares no service name"},
		},
		{
			name: "an empty service name is rejected",
			args: args{in: `[{"service": "", "role": "x"}]`},
			want: want{err: "declares no service name"},
		},
		{
			name: "the same service declared twice is rejected",
			args: args{in: `[{"service": "cart"}, {"service": "cart"}]`},
			want: want{err: `declares "cart" twice`},
		},
		{
			name: "an empty list is rejected",
			args: args{in: `[]`},
			want: want{err: "no manifests declared"},
		},
		{
			name: "malformed json is rejected",
			args: args{in: `[{"service": `},
			want: want{err: "decode manifests"},
		},
		{
			name: "a bare object rather than a list is rejected",
			args: args{in: `{"service": "checkout"}`},
			want: want{err: "decode manifests"},
		},
		{
			name: "empty input is rejected",
			args: args{in: ""},
			want: want{err: "decode manifests"},
		},
		{
			name: "unknown fields are ignored",
			args: args{in: `[{"service": "checkout", "future_field": {"a": 1}}]`},
			want: want{
				services: []string{"checkout"}, roles: []string{""}, rare: []bool{false},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ms, err := parseManifests([]byte(tt.args.in))

			var got want
			for _, m := range ms {
				got.services = append(got.services, m.Service)
				got.roles = append(got.roles, m.Role)
				got.rare = append(got.rare, m.Rare)
				got.executed = append(got.executed, m.Executed...)
				got.dormant = append(got.dormant, m.Dormant...)
			}
			if err != nil && strings.Contains(err.Error(), tt.want.err) {
				got.err = tt.want.err
			} else if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestAdvisories(t *testing.T) {
	type args struct {
		claims []Claim
	}
	type want struct {
		advisories []string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{name: "no claims", args: args{claims: nil}, want: want{advisories: nil}},
		{
			name: "one claim with one advisory",
			args: args{claims: []Claim{{Advisories: []string{"GO-2021-0113"}}}},
			want: want{advisories: []string{"GO-2021-0113"}},
		},
		{
			name: "one claim carrying several advisories",
			args: args{claims: []Claim{{
				Advisories: []string{"GO-2020-0036", "GO-2021-0061", "GO-2022-0956"},
			}}},
			want: want{advisories: []string{"GO-2020-0036", "GO-2021-0061", "GO-2022-0956"}},
		},
		{
			name: "several claims are flattened in order",
			args: args{claims: []Claim{
				{Module: "a", Advisories: []string{"GO-1", "GO-2"}},
				{Module: "b", Advisories: []string{"GO-3"}},
			}},
			want: want{advisories: []string{"GO-1", "GO-2", "GO-3"}},
		},
		{
			name: "a claim with no advisories contributes nothing",
			args: args{claims: []Claim{{Module: "a"}, {Module: "b", Advisories: []string{"GO-1"}}}},
			want: want{advisories: []string{"GO-1"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{advisories: Advisories(tt.args.claims)})
		})
	}
}

func TestLoadManifests(t *testing.T) {
	type want struct {
		services []string
		rare     []string
		err      error
	}

	tests := []struct {
		name string
		want want
	}{
		{
			name: "the shipped contract covers the three programs the fleet runs",
			want: want{
				services: []string{"checkout", "cart", "reporting-rare"},
				rare:     []string{"reporting-rare"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ms, err := loadManifests()

			got := want{err: err}
			for _, m := range ms {
				got.services = append(got.services, m.Service)
				if m.Rare {
					got.rare = append(got.rare, m.Service)
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestManifestVersionsMatchTheFixturePins(t *testing.T) {
	type want struct {
		mismatches []string
		err        error
	}

	tests := []struct {
		name  string
		gomod string
		want  want
	}{
		{
			name:  "every claimed version is the version fixtures/ is pinned to",
			gomod: "../fixtures/go.mod",
			want:  want{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pins, err := fixturePins(tt.gomod)
			if err != nil {
				assert.Equal(t, tt.want, want{err: err})
				return
			}

			ms, err := loadManifests()
			if err != nil {
				assert.Equal(t, tt.want, want{err: err})
				return
			}

			got := want{}
			for _, m := range ms {
				for _, c := range append(append([]Claim{}, m.Executed...), m.Dormant...) {
					pinned, ok := pins[c.Module]
					switch {
					case !ok:
						got.mismatches = append(got.mismatches, m.Service+" claims "+
							c.Module+", which fixtures/go.mod does not pin at all")
					case pinned != c.Version:
						got.mismatches = append(got.mismatches, m.Service+" claims "+
							c.Module+"@"+c.Version+", but fixtures/go.mod pins "+pinned)
					}
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func fixturePins(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f, err := modfile.Parse(path, b, nil)
	if err != nil {
		return nil, err
	}

	pins := map[string]string{}
	for _, r := range f.Replace {
		if r.New.Version != "" {
			pins[r.Old.Path] = r.New.Version
		}
	}
	return pins, nil
}
