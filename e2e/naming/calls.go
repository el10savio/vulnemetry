package main

import (
	"strings"

	"github.com/tidwall/gjson"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"
	yamlv2 "gopkg.in/yaml.v2"
)

type Site struct {
	Name   string
	Shape  string
	Symbol string
	Call   func()
}

func Sites() []Site {
	return []Site{
		{
			Name:   "plain-package-function",
			Shape:  "no receiver: the control case",
			Symbol: "golang.org/x/text/language.Parse",
			Call:   parseLanguageTags,
		},
		{
			Name:   "pointer-receiver-and-escaped-module-path",
			Shape:  "pointer receiver `(*Decoder).Decode` + `%2e`-escaped module path",
			Symbol: "gopkg.in/yaml.v2.Decoder.Decode",
			Call:   decodeYAMLv2,
		},
		{
			Name:   "value-receiver",
			Shape:  "value receiver `Result.Get`, which pprof writes without parentheses",
			Symbol: "github.com/tidwall/gjson.Result.Get",
			Call:   queryJSON,
		},
		{
			Name:   "nested-package-path",
			Shape:  "package path nested well below the module path, plus a value receiver",
			Symbol: "golang.org/x/text/unicode/norm.Form.Append",
			Call:   normalizeText,
		},
	}
}

var langTags = []string{"en-US", "zh-Hant-TW", "de-DE-u-co-phonebk", "sr-Latn-RS", "pt-BR"}

func parseLanguageTags() {
	for i := 0; i < 2000; i++ {
		for _, tag := range langTags {
			//nolint:errcheck // the result is irrelevant; executing the function is the point
			_, _ = language.Parse(tag)
		}
	}
}

const yamlDoc = `
services:
  checkout: {replicas: 3, image: "checkout:1.4.2", ports: [8080, 8081]}
  cart:     {replicas: 2, image: "cart:0.9.1",     ports: [8080]}
  payment:  {replicas: 5, image: "payment:2.0.0",  ports: [8080, 9090, 9091]}
limits: {cpu: "500m", memory: "512Mi"}
labels: {team: platform, tier: backend}
`

func decodeYAMLv2() {
	for i := 0; i < 500; i++ {
		var out map[string]any
		_ = yamlv2.NewDecoder(strings.NewReader(yamlDoc)).Decode(&out)
	}
}

const jsonDoc = `{
  "service": "checkout",
  "instances": [
    {"id": "a", "healthy": true,  "latency_ms": 12.4},
    {"id": "b", "healthy": false, "latency_ms": 98.1},
    {"id": "c", "healthy": true,  "latency_ms": 7.7}
  ],
  "meta": {"region": "eu-west-1", "version": "1.4.2"}
}`

func queryJSON() {
	for i := 0; i < 5000; i++ {
		parsed := gjson.Parse(jsonDoc)
		_ = parsed.Get("instances.#.latency_ms")
		_ = parsed.Get("meta.region")
	}
}

var unnormalized = []byte("Á é í ó ú ñ ç")

func normalizeText() {
	buf := make([]byte, 0, 128)
	for i := 0; i < 20000; i++ {
		buf = norm.NFC.Append(buf[:0], unnormalized...)
	}
	_ = buf
}
