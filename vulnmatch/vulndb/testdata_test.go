package vulndb

// Shared fixtures

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	reportText = `{
	  "id": "GO-2021-0113",
	  "aliases": ["CVE-2021-38561", "GHSA-ppp9-7jff-5vj2"],
	  "summary": "Out-of-bounds read in golang.org/x/text/language",
	  "modified": "2024-05-20T00:00:00Z",
	  "affected": [{
	    "package": {"name": "golang.org/x/text", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.7"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "golang.org/x/text/language",
	      "symbols": ["MatchStrings", "MustParse", "Parse", "ParseAcceptLanguage"]
	    }]}
	  }]
	}`

	reportYAML = `{
	  "id": "GO-2020-0036",
	  "aliases": ["CVE-2019-11254", "GHSA-wxc4-f4m6-wwqv"],
	  "summary": "Excessive resource consumption in gopkg.in/yaml.v2",
	  "affected": [{
	    "package": {"name": "gopkg.in/yaml.v2", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.2.8"}]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "gopkg.in/yaml.v2", "symbols": ["Decoder.Decode", "Unmarshal"]
	    }]}
	  }]
	}`

	reportStdlib = `{
	  "id": "GO-2023-1571",
	  "aliases": ["CVE-2022-41723"],
	  "summary": "Denial of service in net/http",
	  "affected": [{
	    "package": {"name": "stdlib", "ecosystem": "Go"},
	    "ranges": [{"type": "SEMVER", "events": [
	      {"introduced": "0"}, {"fixed": "1.19.6"},
	      {"introduced": "1.20.0-0"}, {"fixed": "1.20.1"}
	    ]}],
	    "ecosystem_specific": {"imports": [{
	      "path": "net/http", "symbols": ["Transport.RoundTrip"]
	    }]}
	  }]
	}`
)

func defaultReports() map[string]string {
	return map[string]string{
		"GO-2021-0113": reportText,
		"GO-2020-0036": reportYAML,
		"GO-2023-1571": reportStdlib,
	}
}

func zipReports(t *testing.T, reports map[string]string, extra map[string]string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for id, body := range reports {
		w, err := zw.Create("ID/" + id + ".json")
		require.NoError(t, err)
		_, err = w.Write([]byte(body))
		require.NoError(t, err)
	}
	for name, body := range extra {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

type osvRecord struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases,omitempty"`
	DatabaseSpecific struct {
		Severity string `json:"severity,omitempty"`
	} `json:"database_specific"`
}

func ghsa(id, severity string) osvRecord {
	r := osvRecord{ID: id}
	r.DatabaseSpecific.Severity = severity
	return r
}

func goRecord(id string, aliases ...string) osvRecord {
	return osvRecord{ID: id, Aliases: aliases}
}

func defaultSeverityRecords() []osvRecord {
	return []osvRecord{
		ghsa("GHSA-ppp9-7jff-5vj2", "HIGH"),
		ghsa("GHSA-wxc4-f4m6-wwqv", "MODERATE"),
		goRecord("GO-2021-0113", "CVE-2021-38561", "GHSA-ppp9-7jff-5vj2"),
		goRecord("GO-2020-0036", "CVE-2019-11254", "GHSA-wxc4-f4m6-wwqv"),
		goRecord("GO-2023-1571", "CVE-2022-41723"),
	}
}

func zipSeverities(t *testing.T, records []osvRecord, extra map[string]string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, rec := range records {
		w, err := zw.Create(rec.ID + ".json")
		require.NoError(t, err)
		require.NoError(t, json.NewEncoder(w).Encode(rec))
	}
	for name, body := range extra {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

type upstream struct {
	modified string

	indexStatus, dbStatus, severityStatus int
	indexBody, dbBody, severityBody       []byte

	indexHits, dbHits, severityHits int
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	return &upstream{
		modified:       "2024-05-20T00:00:00Z",
		indexStatus:    http.StatusOK,
		dbStatus:       http.StatusOK,
		severityStatus: http.StatusOK,
		dbBody:         zipReports(t, defaultReports(), nil),
		severityBody:   zipSeverities(t, defaultSeverityRecords(), nil),
	}
}

func (u *upstream) serve(t *testing.T) *HTTP {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/index/db.json", func(w http.ResponseWriter, _ *http.Request) {
		u.indexHits++
		if u.indexStatus != http.StatusOK {
			w.WriteHeader(u.indexStatus)
			return
		}
		if u.indexBody != nil {
			_, _ = w.Write(u.indexBody)
			return
		}
		fmt.Fprintf(w, `{"modified": %q}`, u.modified) //nolint:errcheck // httptest handler
	})
	mux.HandleFunc("/vulndb.zip", func(w http.ResponseWriter, _ *http.Request) {
		u.dbHits++
		if u.dbStatus != http.StatusOK {
			w.WriteHeader(u.dbStatus)
			return
		}
		_, _ = w.Write(u.dbBody)
	})
	mux.HandleFunc("/all.zip", func(w http.ResponseWriter, _ *http.Request) {
		u.severityHits++
		if u.severityStatus != http.StatusOK {
			w.WriteHeader(u.severityStatus)
			return
		}
		_, _ = w.Write(u.severityBody)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	f := New(nil, Upstream{})
	f.indexURL = srv.URL + "/index/db.json"
	f.dbURL = srv.URL + "/vulndb.zip"
	f.severityURL = srv.URL + "/all.zip"
	return f
}

func upstreamErr(f *HTTP, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	msg = strings.ReplaceAll(msg, f.indexURL, "<index>")
	msg = strings.ReplaceAll(msg, f.dbURL, "<db>")
	msg = strings.ReplaceAll(msg, f.severityURL, "<severity>")
	return msg
}
