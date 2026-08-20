package main

//go:generate go tool mockgen -source=main.go -destination=mock_main_test.go -package=main -self_package=github.com/el10savio/vulnemetry/e2e/fleet

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/el10savio/vulnemetry/vulncore/symbol"
	"github.com/el10savio/vulnemetry/vulnmatch"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
	"github.com/el10savio/vulnemetry/vulnmatch/pgsource"
)

func main() {
	opts := parseFlags()

	manifests, err := loadManifests()
	if err != nil {
		die("%v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()

	rows, shared, closeDB := dialStack(ctx, opts)
	defer closeDB()

	code, err := run(ctx, rows, manifests, opts.runFor, opts.settle,
		dockerSyncActivityReader{project: opts.project}, shared)
	if err != nil {
		die("%v", err)
	}

	os.Exit(code)
}

type options struct {
	promURL string
	runFor  time.Duration
	settle  time.Duration
	timeout time.Duration
	pgDSN   string
	project string
}

func parseFlags() options {
	var o options

	flag.StringVar(&o.promURL, "prom", envOr("PROM_URL", "http://localhost:9090"),
		"Prometheus base URL — the store the fleet view is read back from")
	flag.DurationVar(&o.runFor, "run-for", 2*time.Minute,
		"how long the fixtures were told to produce; no verdict is reached before this elapses")
	flag.DurationVar(&o.settle, "settle", 20*time.Second,
		"how long the row count must stop growing before the pipeline counts as drained")
	flag.DurationVar(&o.timeout, "timeout", 12*time.Minute, "overall budget")
	flag.StringVar(&o.pgDSN, "pg", "postgres://vulnemetry:vulnemetry@localhost:5432/vulndb?sslmode=disable",
		"shared vulnerability database DSN")
	flag.StringVar(&o.project, "project", "vulnemetry", "compose project whose collector replicas to inspect")
	flag.Parse()

	return o
}

func dialStack(ctx context.Context, opts options) (*promRowReader, sharedDBReader, func()) {
	rows, err := newPromRowReader(opts.promURL)
	if err != nil {
		die("%v", err)
	}
	if err := waitReady(ctx, rows, readyTimeout); err != nil {
		die("%v\n  at %s", err, opts.promURL)
	}

	pool, err := pgsource.Connect(ctx, opts.pgDSN)
	if err != nil {
		die("connect to the shared vulnerability database — is the stack up? (`make up`) (%v)", err)
	}

	return rows, pgSharedDBReader{store: pgsource.New(pool)}, pool.Close
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "\nfleet: "+format+"\n", args...)
	os.Exit(2)
}

type rowReader interface {
	Count(ctx context.Context) (uint64, error)
	Rows(ctx context.Context) ([]hit, error)
}

func run(ctx context.Context, rows rowReader, manifests []Manifest, runFor, settle time.Duration,
	acts syncActivityReader, shared sharedDBReader) (int, error) {
	start := time.Now().UTC()

	printContract(manifests)

	if err := notePreexisting(ctx, rows); err != nil {
		return 0, err
	}

	if err := drainPipeline(ctx, rows, start, runFor, settle); err != nil {
		return 0, err
	}

	db, err := loadVulnDB(ctx)
	if err != nil {
		return 0, err
	}

	found, err := rows.Rows(ctx)
	if err != nil {
		return 0, err
	}

	results := append(checkAll(manifests, found, db), fleetCheck(ctx, acts, shared))
	report(results, found)

	return exitCode(results), nil
}

func printContract(manifests []Manifest) {
	fmt.Println("==> the contract these programs are held to")
	for _, m := range manifests {
		fmt.Printf("    %-16s executes %v, dormant %v, rare=%v\n",
			m.Service, Advisories(m.Executed), Advisories(m.Dormant), m.Rare)
	}
}

func notePreexisting(ctx context.Context, rows rowReader) error {
	preexisting, err := rows.Count(ctx)
	if err != nil {
		return err
	}

	if preexisting > 0 {
		fmt.Printf("    note: %d row(s) predate this run and are excluded by the counter baseline\n", preexisting)
	}

	return nil
}

func drainPipeline(ctx context.Context, rows rowReader, start time.Time, runFor, settle time.Duration) error {
	fmt.Printf("\n==> waiting for the run to finish and the pipeline to drain (produce %s, settle %s)\n", runFor, settle)

	total, err := waitForDrain(ctx, rows, start, runFor, settle)
	if err != nil {
		return err
	}
	fmt.Printf("    drained at %d rows\n", total)

	return nil
}

func loadVulnDB(ctx context.Context) (*osv.DB, error) {
	fmt.Println("\n==> loading the vulnerability database (the same source the collector used)")

	db, err := vulnmatch.Fetch(ctx, vulnmatch.Config{})
	if err != nil {
		return nil, fmt.Errorf("fetch vulnerability database: %w", err)
	}
	fmt.Printf("    %d entries\n", db.Count())

	return db, nil
}

func exitCode(results []checkResult) int {
	for _, r := range results {
		if r.Status == statusFail {
			return 1
		}
	}

	return 0
}

type hit struct {
	Service   string
	Replica   string
	OSVID     string
	Symbol    string
	Package   string
	Module    string
	Version   string
	Severity  string
	MatchKind string
	Samples   uint32

	Observer string
}

const readyTimeout = 3 * time.Minute

func waitReady(ctx context.Context, rows *promRowReader, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	var lastErr error
	for {
		ready, err := rows.Ready(ctx)
		lastErr = err
		if err == nil && ready {
			return nil
		}
		if time.Now().After(deadline) {
			if lastErr != nil {
				return fmt.Errorf("query Prometheus after %s: %w; the stack may not be up", limit, lastErr)
			}
			return fmt.Errorf("no collector decoded any event within %s; the fleet is not reporting", limit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func waitForDrain(ctx context.Context, rows rowReader, since time.Time, runFor, settle time.Duration) (uint64, error) {
	poll := drainPoll
	last, stableAt := uint64(0), time.Now()

	for {
		n, err := rows.Count(ctx)
		if err != nil {
			return 0, err
		}

		now := time.Now()
		if n != last {
			last, stableAt = n, now
		}

		elapsed, stableFor := now.Sub(since), now.Sub(stableAt)
		if drained(elapsed, stableFor, runFor, settle) {
			return n, nil
		}

		fmt.Printf("    %6s elapsed, %d rows, stable %s\n",
			elapsed.Truncate(time.Second), n, stableFor.Truncate(time.Second))

		select {
		case <-ctx.Done():
			return n, drainTimeout(elapsed, n)
		case <-time.After(poll):
		}
	}
}

func drainTimeout(elapsed time.Duration, n uint64) error {
	return fmt.Errorf("timed out after %s with %d rows; the run never settled, check "+
		"`docker compose -f demo/docker-compose.yml logs collector checkout cart`",
		elapsed.Truncate(time.Second), n)
}

var drainPoll = 5 * time.Second

func drained(elapsed, stableFor, runFor, settle time.Duration) bool {
	return elapsed >= runFor && stableFor >= settle
}

func report(results []checkResult, rows []hit) {
	failed := printResults(results)
	printObserved(rows)

	fmt.Printf("\n%s\n", strings.Repeat("─", 100))
	if failed == 0 {
		fmt.Printf("PASS — %d checks, %d rows\n", len(results), len(rows))
	} else {
		fmt.Printf("FAIL — %d of %d checks failed, %d rows\n", failed, len(results), len(rows))
	}
}

func printResults(results []checkResult) int {
	fmt.Printf("\n%s\n", strings.Repeat("─", 100))
	fmt.Println("RESULTS")
	fmt.Printf("%s\n", strings.Repeat("─", 100))

	var failed int
	for _, r := range results {
		fmt.Printf("%-6s %-4s %s\n", r.Status, r.ID, r.Name)
		for _, d := range r.Detail {
			fmt.Printf("            %s\n", d)
		}

		if r.Status == statusFail {
			failed++
		}
	}

	return failed
}

type observedKey struct{ service, osv, kind, severity, observer, symbol string }

func printObserved(rows []hit) {
	fmt.Printf("\n%s\n", strings.Repeat("─", 100))
	fmt.Println("OBSERVED")
	fmt.Printf("%s\n", strings.Repeat("─", 100))
	fmt.Printf("%-22s %-15s %-9s %-8s %-9s %10s  %s\n",
		"SERVICE", "OSV", "MATCH", "SEVERITY", "OBSERVER", "SAMPLES", "SYMBOL")

	agg := aggregate(rows)
	keys := sortedObserved(agg)

	for _, k := range keys {
		fmt.Printf("%-22s %-15s %-9s %-8s %-9s %10d  %s\n",
			k.service, k.osv, k.kind, k.severity, k.observer, agg[k], k.symbol)
	}

	if len(keys) == 0 {
		fmt.Println("(nothing)")
		return
	}

	fmt.Println("\nSAMPLES is per observer and the two are NOT comparable: cpu weights are " +
		"proportional to CPU\ntime, goroutine weights to wall-clock occupancy. Rows differing " +
		"only by observer are the same\nfinding measured two ways, not two findings.")
}

func aggregate(rows []hit) map[observedKey]uint64 {
	agg := map[observedKey]uint64{}
	for _, h := range rows {
		agg[observedKey{h.Service, h.OSVID, h.MatchKind, h.Severity, h.Observer, h.Symbol}] += uint64(h.Samples)
	}

	return agg
}

func sortedObserved(agg map[observedKey]uint64) []observedKey {
	keys := make([]observedKey, 0, len(agg))
	for k := range agg {
		keys = append(keys, k)
	}

	sort.Slice(keys, func(i, j int) bool {
		if keys[i].osv != keys[j].osv {
			return keys[i].osv < keys[j].osv
		}
		if keys[i].service != keys[j].service {
			return keys[i].service < keys[j].service
		}
		if keys[i].symbol != keys[j].symbol {
			return keys[i].symbol < keys[j].symbol
		}

		return keys[i].observer < keys[j].observer
	})

	return keys
}

func symbolsFor(db *osv.DB, module, osvID string) (map[string]bool, bool) {
	syms := map[string]bool{}
	found, symbolLevel := false, false
	for _, rec := range db.Records(module) {
		if rec.OSVID != osvID {
			continue
		}
		found = true
		for _, imp := range rec.Imports {
			for _, s := range imp.Symbols {
				symbolLevel = true
				syms[symbol.FromOSV(imp.Path, s)] = true
			}
		}
	}
	if !found {
		return nil, false
	}
	return syms, symbolLevel
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
