//go:build naming

package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnprofiler"
)

const govulncheckVersion = "golang.org/x/vuln/cmd/govulncheck@v1.6.0"

func TestCanonicalFormMatchesGovulncheck(t *testing.T) {
	type args struct {
		window  time.Duration
		windows int
	}
	type want struct {
		sitesTheOracleNames int
		divergences         int
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "every declared site is named identically by both sides",
			args: args{window: 2 * time.Second, windows: 4},
			want: want{sitesTheOracleNames: len(Sites()), divergences: 0},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oracle := runGovulncheck(t)
			require.NotEmpty(t, oracle)

			observed := map[string]struct{}{}
			for _, ev := range observeFor(t, tt.args.window, tt.args.windows) {
				observed[ev.Symbol] = struct{}{}
			}
			require.NotEmpty(t, observed)

			declared := map[string]Site{}
			for _, s := range Sites() {
				declared[s.Symbol] = s
			}

			var got want
			var mismatches []string
			for _, sym := range oracle {
				site, isDeclared := declared[sym]
				if !isDeclared {
					continue
				}
				got.sitesTheOracleNames++

				if _, ok := observed[sym]; ok {
					continue
				}
				got.divergences++
				mismatches = append(mismatches, fmt.Sprintf(
					"  site %q (%s)\n"+
						"    govulncheck names it: %q\n"+
						"    the producer never emitted that string. "+
						"Nearest observed names in the same package:\n%s",
					site.Name, site.Shape, sym, nearMisses(observed, sym)))
			}
			sort.Strings(mismatches)

			assert.Equal(t, tt.want, got)
		})
	}
}

func observeFor(t *testing.T, window time.Duration, windows int) []vulncore.ExecEvent {
	t.Helper()

	var all []vulncore.ExecEvent
	for i := 0; i < windows; i++ {
		all = append(all, observe(t, window)...)
	}
	return all
}

func observe(t *testing.T, window time.Duration) []vulncore.ExecEvent {
	t.Helper()

	prod, err := vulnprofiler.New(
		vulnprofiler.Config{Service: "naming", Window: window},
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sites := Sites()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			default:
				for _, s := range sites {
					s.Call()
				}
			}
		}
	}()

	events, err := prod.CaptureOnce(ctx)
	require.NoError(t, err)
	cancel()
	<-done

	return events
}

func nearMisses(observed map[string]struct{}, want string) string {
	pkg := want[:strings.LastIndex(want, ".")]
	var candidates []string
	for sym := range observed {
		if strings.HasPrefix(sym, pkg+".") {
			candidates = append(candidates, "      "+sym)
		}
	}
	if len(candidates) == 0 {
		return "      (none — nothing from that package was observed executing at all)"
	}
	sort.Strings(candidates)
	return strings.Join(candidates, "\n")
}

func runGovulncheck(t *testing.T) []string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "go", "run", govulncheckVersion, "-format", "json", ".")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	_ = cmd.Run()
	if stdout.Len() == 0 {
		t.Fatalf("govulncheck produced no output: %s", stderr.String())
	}

	out, err := parseGovulncheck(&stdout)
	require.NoError(t, err)
	return out
}

func keys(m map[string]Site) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
