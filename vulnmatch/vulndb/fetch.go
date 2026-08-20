package vulndb

// Where the index comes from and how it stays current

//go:generate go tool mockgen -source=fetch.go -destination=mock_fetch_test.go -package=vulndb -self_package=github.com/el10savio/vulnemetry/vulnmatch/vulndb

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

type Upstream struct {
	DBURL       string
	IndexURL    string
	SeverityURL string
}

var DefaultUpstream = Upstream{
	DBURL:       "https://vuln.go.dev/vulndb.zip",
	IndexURL:    "https://vuln.go.dev/index/db.json",
	SeverityURL: "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
}

func (u Upstream) orDefault() Upstream {
	if u.DBURL == "" {
		u.DBURL = DefaultUpstream.DBURL
	}
	if u.IndexURL == "" {
		u.IndexURL = DefaultUpstream.IndexURL
	}
	if u.SeverityURL == "" {
		u.SeverityURL = DefaultUpstream.SeverityURL
	}
	return u
}

type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

const DefaultTimeout = 2 * time.Minute

type Fetcher interface {
	Fetch(ctx context.Context) (*osv.DB, error)
	CheckModified(ctx context.Context) (string, error)
	GoVulnDB(ctx context.Context) ([]*osv.Entry, error)
	Severities(ctx context.Context) (map[string]string, error)
}

type HTTP struct {
	client HTTPDoer

	dbURL, indexURL, severityURL string

	lastMod  string
	haveOnce bool
}

var _ Fetcher = (*HTTP)(nil)

func New(client HTTPDoer, up Upstream) *HTTP {
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	up = up.orDefault()
	return &HTTP{
		client:      client,
		dbURL:       up.DBURL,
		indexURL:    up.IndexURL,
		severityURL: up.SeverityURL,
	}
}

func (f *HTTP) Fetch(ctx context.Context) (*osv.DB, error) {
	modified, err := f.CheckModified(ctx)
	if err != nil {
		return nil, err
	}
	if f.haveOnce && modified != "" && modified == f.lastMod {
		return nil, nil
	}

	entries, err := f.GoVulnDB(ctx)
	if err != nil {
		return nil, err
	}

	severity, err := f.Severities(ctx)
	if err != nil {
		severity = nil
	}

	f.lastMod, f.haveOnce = modified, true

	return osv.NewDB(entries, severity), nil
}

func (f *HTTP) CheckModified(ctx context.Context) (string, error) {
	body, err := f.get(ctx, f.indexURL)
	if err != nil {
		return "", err
	}
	var idx struct {
		Modified string `json:"modified"`
	}
	if err := json.Unmarshal(body, &idx); err != nil {
		return "", fmt.Errorf("decode db index: %w", err)
	}

	return idx.Modified, nil
}

func (f *HTTP) GoVulnDB(ctx context.Context) ([]*osv.Entry, error) {
	zr, err := f.zip(ctx, f.dbURL)
	if err != nil {
		return nil, err
	}
	var entries []*osv.Entry
	for _, file := range zr.File {
		if !strings.HasPrefix(file.Name, "ID/") || !strings.HasSuffix(file.Name, ".json") {
			continue
		}

		var e osv.Entry
		if err := decodeZipJSON(file, &e); err != nil {
			return nil, err
		}

		if strings.HasPrefix(e.ID, "GO-") {
			entries = append(entries, &e)
		}
	}

	if len(entries) == 0 {
		return nil, errors.New("go vulnerability database archive contained no GO- reports")
	}

	return entries, nil
}

type severityRecord struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

func (f *HTTP) Severities(ctx context.Context) (map[string]string, error) {
	zr, err := f.zip(ctx, f.severityURL)
	if err != nil {
		return nil, err
	}

	ghsa, goRecords, err := readSeverityArchive(zr)
	if err != nil {
		return nil, err
	}

	out := joinSeverities(ghsa, goRecords)

	return out, nil
}

func readSeverityArchive(zr *zip.Reader) (map[string]string, []severityRecord, error) {
	ghsa := map[string]string{}
	var goRecords []severityRecord

	for _, file := range zr.File {
		if !strings.HasSuffix(file.Name, ".json") {
			continue
		}

		var r severityRecord
		if err := decodeZipJSON(file, &r); err != nil {
			return nil, nil, err
		}

		switch {
		case strings.HasPrefix(r.ID, "GHSA-") && r.DatabaseSpecific.Severity != "":
			ghsa[r.ID] = r.DatabaseSpecific.Severity
		case strings.HasPrefix(r.ID, "GO-"):
			goRecords = append(goRecords, r)
		}
	}

	return ghsa, goRecords, nil
}

func joinSeverities(ghsa map[string]string, goRecords []severityRecord) map[string]string {
	out := make(map[string]string, len(goRecords))
	for _, r := range goRecords {
		for _, alias := range r.Aliases {
			if sev, ok := ghsa[alias]; ok {
				out[r.ID] = sev
				break
			}
		}
	}

	return out
}

func (f *HTTP) zip(ctx context.Context, url string) (*zip.Reader, error) {
	body, err := f.get(ctx, url)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, fmt.Errorf("open %s as zip: %w", url, err)
	}

	return zr, nil
}

func (f *HTTP) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body; the bytes are already in hand

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: %s", url, resp.Status)
	}

	return io.ReadAll(resp.Body)
}

func decodeZipJSON(file *zip.File, v any) error {
	rc, err := file.Open()
	if err != nil {
		return fmt.Errorf("open %s: %w", file.Name, err)
	}
	defer rc.Close() //nolint:errcheck // read-only zip entry
	if err := json.NewDecoder(rc).Decode(v); err != nil {
		return fmt.Errorf("decode %s: %w", file.Name, err)
	}
	return nil
}
