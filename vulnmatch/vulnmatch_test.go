package vulnmatch

import (
	"context"
	"errors"
	"github.com/el10savio/vulnemetry/vulnmatch/detect"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

const snapshotEntry = `{
  "id": "GO-2021-0113",
  "affected": [{
    "package": {"name": "golang.org/x/text", "ecosystem": "Go"},
    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.7"}]}],
    "ecosystem_specific": {"imports": [{
      "path": "golang.org/x/text/language", "symbols": ["Parse"]
    }]}
  }]
}`

func parseEvent() []vulncore.ExecEvent {
	return []vulncore.ExecEvent{{
		Symbol: "golang.org/x/text/language.Parse", Package: "golang.org/x/text/language",
		Module: "golang.org/x/text", Version: "0.3.6", Samples: 3,
	}}
}

func writeSnapshotDir(t *testing.T, reports, severity map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "ID"), 0o755))

	for id, body := range reports {
		require.NoError(t, os.WriteFile(
			filepath.Join(dir, "ID", id+".json"), []byte(body), 0o644))
	}
	if severity != nil {
		b := "{"
		first := true
		for id, sev := range severity {
			if !first {
				b += ","
			}
			b += `"` + id + `":"` + sev + `"`
			first = false
		}
		b += "}"
		require.NoError(t, os.WriteFile(filepath.Join(dir, "severity.json"), []byte(b), 0o644))
	}
	return dir
}

type unreachableStore struct{}

func (unreachableStore) RecordsFor(context.Context, []string) (map[string][]osv.Record, error) {
	return nil, errors.New("store unreachable")
}
func (unreachableStore) Entries(context.Context) (int, error) {
	return 0, errors.New("store unreachable")
}
func (unreachableStore) IsPopulated(context.Context) (bool, error) {
	return false, errors.New("store unreachable")
}
func (unreachableStore) UpstreamModified(context.Context) (string, error) {
	return "", errors.New("store unreachable")
}
func (unreachableStore) Populate(context.Context, []*osv.Entry, map[string]string, string) (int, error) {
	return 0, errors.New("store unreachable")
}

func TestConsumeWithoutAnIndexIsAnErrorNotAnEmptyResult(t *testing.T) {
	type args struct {
		clearSource bool
	}
	type want struct {
		hits    []vulncore.Hit
		errIs   bool
		ready   bool
		entries bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a consumer whose source was cleared refuses to match",
			args: args{clearSource: true},
			want: want{hits: nil, errIs: true, ready: false, entries: false},
		},
		{
			name: "a consumer with an index matches normally",
			args: args{clearSource: false},
			want: want{
				hits:  []vulncore.Hit{},
				errIs: false, ready: true, entries: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := consumerWith(t, osv.NewDB(nil, nil))
			if tt.args.clearSource {
				c.SetSource(nil)
			}

			hits, err := c.ConsumeEvents(context.Background(), parseEvent())

			got := want{errIs: errors.Is(err, ErrNoIndex), ready: c.Ready()}
			if hits != nil {
				got.hits = hits
			}
			if _, eerr := c.Entries(context.Background()); eerr == nil {
				got.entries = true
			}
			if !tt.args.clearSource {
				got.hits = []vulncore.Hit{}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func testLogger(t *testing.T) *slog.Logger {
	t.Helper()
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func consumerWith(t *testing.T, db osv.Source) *Consumer {
	t.Helper()

	c := &Consumer{log: testLogger(t), detector: detect.New(db)}
	c.ready.Store(db != nil)

	return c
}

func osvIDs(t *testing.T, c *Consumer, events []vulncore.ExecEvent) []string {
	t.Helper()
	hits, err := c.ConsumeEvents(context.Background(), events)
	require.NoError(t, err)

	var out []string
	for _, hit := range hits {
		out = append(out, hit.OSVID)
	}
	return out
}

func fixedDB(t *testing.T, osvID string) *osv.DB {
	t.Helper()
	return osv.NewDB([]*osv.Entry{{
		ID: osvID,
		Affected: []osv.Affected{{
			Package: struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			}{Name: "example.com/m", Ecosystem: "Go"},
			Ranges: []osv.Range{{Type: "SEMVER",
				Events: []osv.RangeEvent{{Introduced: "0"}}}},
		}},
	}}, nil)
}

func refreshEvent() []vulncore.ExecEvent {
	return []vulncore.ExecEvent{{
		Module: "example.com/m", Version: "1.0.0",
		Package: "example.com/m", Symbol: "example.com/m.F", Samples: 1,
	}}
}

func TestConfigRefreshInterval(t *testing.T) {
	type args struct {
		refresh time.Duration
	}
	type want struct {
		interval time.Duration
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an unset interval falls back to the default rather than to zero",
			args: args{refresh: 0},
			want: want{interval: DefaultRefresh},
		},
		{
			name: "a negative interval is preserved as the disable signal",
			args: args{refresh: -1},
			want: want{interval: -1},
		},
		{
			name: "an explicit interval is used as given",
			args: args{refresh: 30 * time.Minute},
			want: want{interval: 30 * time.Minute},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := want{interval: Config{Refresh: tt.args.refresh}.Resolve().Refresh}

			assert.Equal(t, tt.want, got)
		})
	}
}

type installs struct {
	c   *Consumer
	src osv.Source
	err error
}

func (r installs) Run(context.Context) {}

func (r installs) RefreshOnce(context.Context) error {
	if r.err != nil {
		return r.err
	}
	r.c.SetSource(r.src)

	return nil
}

func TestRefreshLightsUpAgainstAlreadyExecutingCode(t *testing.T) {
	type want struct {
		beforeRefresh []string
		afterRefresh  []string
	}

	c := consumerWith(t, osv.NewDB(nil, nil))
	got := want{beforeRefresh: osvIDs(t, c, refreshEvent())}

	c.refresher = installs{c: c, src: fixedDB(t, "GO-2026-0001")}
	require.NoError(t, c.RefreshOnce(context.Background()))

	got.afterRefresh = osvIDs(t, c, refreshEvent())

	assert.Equal(t, want{beforeRefresh: nil, afterRefresh: []string{"GO-2026-0001"}}, got)
}

func TestAFailedRefreshKeepsTheLastGoodIndex(t *testing.T) {
	c := consumerWith(t, fixedDB(t, "GO-ORIGINAL"))

	c.refresher = installs{c: c, err: context.DeadlineExceeded}
	require.Error(t, c.RefreshOnce(context.Background()))

	assert.Equal(t, []string{"GO-ORIGINAL"}, osvIDs(t, c, refreshEvent()))
}

func TestNewWithoutASharedStoreIsRefused(t *testing.T) {
	_, err := New(context.Background(), Config{})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no shared store")
}
