package vulnprofiler

// The producing half, as a library: a running process in, canonical execution
// counters out. New gives you a Producer, Run samples in a loop, Handler serves
// what accumulated.

import (
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnprofiler/counters"
	"github.com/el10savio/vulnemetry/vulnprofiler/observe"
	"github.com/el10savio/vulnemetry/vulnprofiler/resolve"
	"github.com/el10savio/vulnemetry/vulnprofiler/sample"
)

type symbolResolver interface {
	Resolve(name string) (vulncore.Frame, string)
}

type Config struct {
	Service string

	Replica string

	Window time.Duration

	SnapshotInterval time.Duration

	MaxPause time.Duration
}

type Producer struct {
	cfg      Config
	resolver symbolResolver
	table    *counters.Table
	bootID   string
	profiler observe.CPUProfiler
	snapshot observe.Snapshotter

	goos, goarch string

	buf            []runtime.StackRecord
	interval       time.Duration
	cpuUnavailable bool
}

func New(cfg Config) (*Producer, error) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return nil, errors.New("read build info: binary built without module support")
	}
	if cfg.Window <= 0 {
		cfg.Window = 10 * time.Second
	}
	if cfg.SnapshotInterval <= 0 {
		cfg.SnapshotInterval = time.Second
	}
	if cfg.MaxPause <= 0 {
		cfg.MaxPause = 5 * time.Millisecond
	}
	if cfg.Replica == "" {
		cfg.Replica = defaultReplica()
	}
	return &Producer{
		cfg:      cfg,
		resolver: resolve.New(bi),
		table:    counters.New(),
		bootID:   newBootID(),
		profiler: observe.RuntimeCPU{},
		snapshot: observe.RuntimeGoroutines{},
		goos:     runtime.GOOS,
		goarch:   runtime.GOARCH,
		interval: cfg.SnapshotInterval,
	}, nil
}

func (p *Producer) Run(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		events, err := p.CaptureOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if len(events) == 0 {
			continue
		}

		p.table.Fold(events)
	}
}

func (p *Producer) CaptureOnce(ctx context.Context) ([]vulncore.ExecEvent, error) {
	var buf bytes.Buffer

	cpuRunning := p.startCPU(&buf)

	goroutineWeights := p.captureSnapshots(ctx)

	if cpuRunning {
		p.profiler.Stop()
	}

	events := p.enrich(goroutineWeights, vulncore.ObserverGoroutine)
	if !cpuRunning {
		return events, nil
	}

	cpuEvents, err := p.cpuEvents(&buf)
	if err != nil {
		return events, err
	}

	return append(events, cpuEvents...), nil
}

func (p *Producer) startCPU(buf *bytes.Buffer) bool {
	if err := p.profiler.Start(buf); err != nil {
		p.cpuUnavailable = true
		return false
	}

	return true
}

func (p *Producer) cpuEvents(buf *bytes.Buffer) ([]vulncore.ExecEvent, error) {
	prof, err := sample.ParseProfile(buf)
	if err != nil {
		return nil, err
	}

	weights, err := sample.CPUWeights(prof)
	if err != nil {
		return nil, err
	}

	return p.enrich(weights, vulncore.ObserverCPU), nil
}

func (p *Producer) captureSnapshots(ctx context.Context) map[sample.RawFrame]sample.FrameWeight {
	total := make(map[sample.RawFrame]sample.FrameWeight)
	deadline := time.Now().Add(p.cfg.Window)

	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return total
		}

		select {
		case <-time.After(p.waitFor(remaining)):
		case <-ctx.Done():
			return total
		}

		weights, elapsed, ok := p.takeSnapshot()
		if !ok {
			continue
		}

		accumulate(total, weights)
		p.backOffIfSlow(elapsed)
	}
}

func (p *Producer) waitFor(remaining time.Duration) time.Duration {
	wait := p.interval
	if p.snapshot == nil || wait <= 0 {
		wait = remaining
	}

	if wait > remaining {
		return remaining
	}

	return wait
}

func (p *Producer) takeSnapshot() (map[sample.RawFrame]sample.FrameWeight, time.Duration, bool) {
	if p.snapshot == nil {
		return nil, 0, false
	}

	start := time.Now()
	weights, buf, err := p.snapshot.Snapshot(p.buf)
	elapsed := time.Since(start)

	p.buf = buf
	if err != nil {
		return nil, elapsed, false
	}

	return weights, elapsed, true
}

func accumulate(total, weights map[sample.RawFrame]sample.FrameWeight) {
	for rf, w := range weights {
		acc := total[rf]
		acc.Weight += w.Weight
		total[rf] = acc
	}
}

func (p *Producer) backOffIfSlow(elapsed time.Duration) {
	if elapsed <= p.cfg.MaxPause {
		return
	}

	p.interval *= 2
	if p.interval > p.cfg.Window {
		p.interval = p.cfg.Window
	}
}

func (p *Producer) CPUAvailable() bool { return !p.cpuUnavailable }

func (p *Producer) enrich(weights map[sample.RawFrame]sample.FrameWeight, observer string) []vulncore.ExecEvent {
	now := time.Now()
	windowMs := uint32(p.cfg.Window / time.Millisecond)

	byFrame := p.weighByFrame(weights)

	events := make([]vulncore.ExecEvent, 0, len(byFrame))
	for k, weight := range byFrame {
		events = append(events, vulncore.ExecEvent{
			Timestamp: now,
			Service:   p.cfg.Service,
			Symbol:    k.symbol,
			Package:   k.pkg,
			Module:    k.module,
			Version:   k.version,
			Samples:   uint32(weight),
			WindowMs:  windowMs,
			GOOS:      p.goos,
			GOARCH:    p.goarch,
			Observer:  observer,
		})
	}

	return events
}

type frameKey struct{ symbol, pkg, module, version string }

func (p *Producer) weighByFrame(weights map[sample.RawFrame]sample.FrameWeight) map[frameKey]int64 {
	byFrame := make(map[frameKey]int64, len(weights))
	for rf, w := range weights {
		frame, reason := p.resolver.Resolve(rf.Function)
		if reason != "" {
			continue
		}

		k := frameKey{frame.Symbol, frame.Package, frame.Module, frame.Version}
		byFrame[k] += w.Weight
	}

	return byFrame
}

const maxScrapesInFlight = 4

func (p *Producer) Handler() http.Handler {
	return promhttp.HandlerFor(p.Registry(), promhttp.HandlerOpts{
		MaxRequestsInFlight: maxScrapesInFlight,
	})
}

func (p *Producer) Snapshot() vulncore.Snapshot {
	return vulncore.Snapshot{
		Service:      p.cfg.Service,
		Replica:      p.cfg.Replica,
		GOOS:         p.goos,
		GOARCH:       p.goarch,
		WindowMs:     uint32(p.cfg.Window.Milliseconds()),
		BootID:       p.bootID,
		CPUAvailable: p.CPUAvailable(),
		Frames:       p.table.Frames(),
	}
}

func (p *Producer) TrackedFrames() int { return p.table.Len() }

func newBootID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b[:])
}

func defaultReplica() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return "unknown"
	}
	return strings.TrimSpace(host)
}
