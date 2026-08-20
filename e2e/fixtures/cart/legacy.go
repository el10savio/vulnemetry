package main

import (
	yamlv3 "gopkg.in/yaml.v3"
)

type legacyRules struct {
	Schema   string            `yaml:"schema"`
	Discount map[string]int    `yaml:"discount"`
	Aliases  map[string]string `yaml:"aliases"`
}

//nolint:unused // deliberately unreachable in the demo; see the file comment.
func parseLegacyRules(doc []byte) (legacyRules, error) {
	var r legacyRules
	err := yamlv3.Unmarshal(doc, &r)
	return r, err
}
