package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const rulesPath = "../../demo/config/prometheus/rules/vulnexec.yml"

type ruleFile struct {
	Groups []struct {
		Name  string `yaml:"name"`
		Rules []struct {
			Record string `yaml:"record"`
			Expr   string `yaml:"expr"`
		} `yaml:"rules"`
	} `yaml:"groups"`
}

var aggregation = regexp.MustCompile(`(?s)\b(sum|max|min|avg|count|topk)\b\s*(?:by\s*\(([^)]*)\))?`)

func loadRules(t *testing.T) ruleFile {
	t.Helper()

	raw, err := os.ReadFile(filepath.Clean(rulesPath))
	require.NoError(t, err)

	var rf ruleFile
	require.NoError(t, yaml.Unmarshal(raw, &rf))
	require.NotEmpty(t, rf.Groups)

	return rf
}

func TestRulesNeverAggregateWeightAcrossObservers(t *testing.T) {
	for _, g := range loadRules(t).Groups {
		for _, r := range g.Rules {
			if !mentionsWeight(r.Expr, r.Record) {
				continue
			}

			assertGroupsBy(t, r.Expr, "observer")
		}
	}
}

func TestRulesPreserveMatchKind(t *testing.T) {
	for _, g := range loadRules(t).Groups {
		for _, r := range g.Rules {
			if !mentionsFleet(r.Expr, r.Record) {
				continue
			}

			assertGroupsBy(t, r.Expr, "match_kind")
		}
	}
}

func mentionsFleet(expr, record string) bool {
	return strings.Contains(expr, "vulnexec_hits_total") ||
		strings.Contains(expr, "vulnexec_samples_total") ||
		strings.Contains(expr, "vulnexec:") ||
		strings.HasPrefix(record, "vulnexec:")
}

func mentionsWeight(expr, record string) bool {
	return strings.Contains(expr, "vulnexec_samples_total") ||
		strings.Contains(expr, "vulnexec:samples:") ||
		strings.HasPrefix(record, "vulnexec:samples:")
}

func assertGroupsBy(t *testing.T, expr, label string) {
	t.Helper()

	for _, m := range aggregation.FindAllStringSubmatch(expr, -1) {
		op, by := m[1], m[2]

		if op == "topk" {
			continue
		}

		assert.Contains(t, splitLabels(by), label)
	}
}

func splitLabels(by string) []string {
	out := make([]string, 0, strings.Count(by, ",")+1)
	for _, l := range strings.Split(by, ",") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}

	return out
}
