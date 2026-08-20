package linetable

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
)

var ErrNoChecksum = errors.New("no recorded checksum")

type Module struct {
	Path    string
	Version string
	Sum     string
}

type SourceFetcher interface {
	Source(m Module) (fs.FS, error)
}

type ProxyFetcher struct {
	Proxy    string
	CacheDir string
	HTTP     *http.Client
}

func (p *ProxyFetcher) Source(m Module) (fs.FS, error) {
	if m.Sum == "" {
		return nil, fmt.Errorf("%s@%s: %w", m.Path, m.Version, ErrNoChecksum)
	}

	zipPath, cleanup, err := p.zipFile(m)
	if err != nil {
		return nil, err
	}
	if cleanup != nil {
		defer cleanup()
	}

	got, err := dirhash.HashZip(zipPath, dirhash.Hash1)
	if err != nil {
		return nil, fmt.Errorf("hash %s@%s: %w", m.Path, m.Version, err)
	}
	if got != m.Sum {
		return nil, fmt.Errorf("%s@%s: checksum mismatch: binary recorded %s, zip hashes to %s",
			m.Path, m.Version, m.Sum, got)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open %s@%s: %w", m.Path, m.Version, err)
	}
	return zr, nil
}

func (p *ProxyFetcher) zipFile(m Module) (string, func(), error) {
	esc, err := module.EscapePath(m.Path)
	if err != nil {
		return "", nil, fmt.Errorf("escape %s: %w", m.Path, err)
	}
	escVer, err := module.EscapeVersion(m.Version)
	if err != nil {
		return "", nil, fmt.Errorf("escape %s@%s: %w", m.Path, m.Version, err)
	}

	if cached := filepath.Join(p.cacheDir(), esc, "@v", escVer+".zip"); fileExists(cached) {
		return cached, nil, nil
	}

	resp, err := p.fetchZip(m, esc, escVer)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // spillToTemp has already consumed it

	return spillToTemp(m, resp.Body)
}

func (p *ProxyFetcher) fetchZip(m Module, esc, escVer string) (*http.Response, error) {
	base := p.proxyBase()
	if base == "" {
		return nil, fmt.Errorf("%s@%s: not in the module cache and no usable GOPROXY", m.Path, m.Version)
	}
	u := strings.TrimSuffix(base, "/") + "/" + esc + "/@v/" + url.PathEscape(escVer) + ".zip"

	client := p.HTTP
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}

	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("fetch %s@%s: %w", m.Path, m.Version, err)
	}

	if resp.StatusCode != http.StatusOK {
		resp.Body.Close() //nolint:errcheck // discarding a non-200 body
		return nil, fmt.Errorf("fetch %s@%s: proxy returned %s", m.Path, m.Version, resp.Status)
	}

	return resp, nil
}

func spillToTemp(m Module, body io.Reader) (string, func(), error) {
	f, err := os.CreateTemp("", "vulnemetry-*.zip")
	if err != nil {
		return "", nil, err
	}

	name := f.Name()
	cleanup := func() { os.Remove(name) } //nolint:errcheck // best-effort removal of a temp file

	if _, err := io.Copy(f, body); err != nil {
		f.Close() //nolint:errcheck // the copy already failed; this path is being abandoned
		cleanup()

		return "", nil, fmt.Errorf("download %s@%s: %w", m.Path, m.Version, err)
	}

	if err := f.Close(); err != nil {
		cleanup()
		return "", nil, err
	}

	return name, cleanup, nil
}

func (p *ProxyFetcher) cacheDir() string {
	if p.CacheDir != "" {
		return p.CacheDir
	}
	return filepath.Join(goEnv("GOMODCACHE"), "cache", "download")
}

func (p *ProxyFetcher) proxyBase() string {
	raw := p.Proxy
	if raw == "" {
		raw = goEnv("GOPROXY")
	}
	if raw == "" {
		return "https://proxy.golang.org"
	}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '|' }) {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "http://") || strings.HasPrefix(part, "https://") {
			return part
		}
	}
	return ""
}

func ZipRoot(m Module) string {
	esc, err := module.EscapePath(m.Path)
	if err != nil {
		esc = m.Path
	}
	return esc + "@" + m.Version
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func goEnv(key string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	out, err := exec.Command("go", "env", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
