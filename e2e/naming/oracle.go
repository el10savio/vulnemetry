package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

type govulncheckMessage struct {
	Finding *struct {
		OSV   string `json:"osv"`
		Trace []struct {
			Module   string `json:"module"`
			Version  string `json:"version"`
			Package  string `json:"package"`
			Function string `json:"function"`
			Receiver string `json:"receiver"`
		} `json:"trace"`
	} `json:"finding"`
}

func parseGovulncheck(r io.Reader) ([]string, error) {
	set := map[string]struct{}{}

	dec := json.NewDecoder(r)
	for dec.More() {
		var msg govulncheckMessage
		if err := dec.Decode(&msg); err != nil {
			return nil, fmt.Errorf("decode govulncheck output: %w", err)
		}
		if msg.Finding == nil || len(msg.Finding.Trace) == 0 {
			continue
		}

		fr := msg.Finding.Trace[0]
		if fr.Function == "" || fr.Package == "" {
			continue
		}
		set[fr.Package+"."+oracleSymbolName(fr.Receiver, fr.Function)] = struct{}{}
	}

	out := make([]string, 0, len(set))
	for sym := range set {
		out = append(out, sym)
	}
	sort.Strings(out)

	return out, nil
}

func oracleSymbolName(receiver, function string) string {
	if receiver == "" {
		return function
	}
	return strings.TrimPrefix(receiver, "*") + "." + function
}
