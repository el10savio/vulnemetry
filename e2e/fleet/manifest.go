package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
)

//go:embed manifests.json
var manifestsJSON []byte

type Manifest struct {
	Service  string  `json:"service"`
	Role     string  `json:"role"`
	Executed []Claim `json:"executed"`
	Dormant  []Claim `json:"dormant"`
	Rare     bool    `json:"rare"`
}

type Claim struct {
	Module     string   `json:"module"`
	Version    string   `json:"version"`
	Advisories []string `json:"advisories"`
	Reason     string   `json:"reason"`
}

func Advisories(claims []Claim) []string {
	var out []string
	for _, c := range claims {
		out = append(out, c.Advisories...)
	}
	return out
}

func loadManifests() ([]Manifest, error) {
	return parseManifests(manifestsJSON)
}

func parseManifests(b []byte) ([]Manifest, error) {
	var ms []Manifest
	if err := json.Unmarshal(b, &ms); err != nil {
		return nil, fmt.Errorf("decode manifests: %w", err)
	}
	if len(ms) == 0 {
		return nil, errors.New("no manifests declared; every check would pass vacuously")
	}

	seen := map[string]bool{}
	for _, m := range ms {
		if m.Service == "" {
			return nil, errors.New("manifest declares no service name")
		}
		if seen[m.Service] {
			return nil, fmt.Errorf("manifest declares %q twice", m.Service)
		}
		seen[m.Service] = true
	}
	return ms, nil
}
