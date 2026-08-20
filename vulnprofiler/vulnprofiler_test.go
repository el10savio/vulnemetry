package vulnprofiler

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/pprof/profile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnprofiler/counters"
	"github.com/el10savio/vulnemetry/vulnprofiler/observe"
	"github.com/el10savio/vulnemetry/vulnprofiler/resolve"
	"github.com/el10savio/vulnemetry/vulnprofiler/sample"
)

func testBuildInfo() *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.24.5",
		Main:      debug.Module{Path: "example.com/app", Version: "v1.0.0"},
		Deps: []*debug.Module{
			{Path: "golang.org/x/text", Version: "v0.3.6"},
			{Path: "gopkg.in/yaml.v2", Version: "v2.2.2"},
		},
	}
}

func newTestProducer(t *testing.T, cfg Config) *Producer {
	t.Helper()
	if cfg.Window <= 0 {
		cfg.Window = time.Millisecond
	}
	return &Producer{
		cfg:      cfg,
		resolver: resolve.New(testBuildInfo()),
		profiler: observe.RuntimeCPU{},
		table:    counters.New(),
		bootID:   "test-boot",
		goos:     runtime.GOOS,
		goarch:   runtime.GOARCH,
	}
}

func samplesBySymbol(t *testing.T, events []vulncore.ExecEvent) map[string]uint32 {
	t.Helper()
	out := make(map[string]uint32, len(events))
	for _, ev := range events {
		_, dup := out[ev.Symbol]
		require.False(t, dup)
		out[ev.Symbol] = ev.Samples
	}
	return out
}

func TestNew(t *testing.T) {
	type args struct {
		cfg Config
	}
	type want struct {
		window time.Duration
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an unset window falls back to the default",
			args: args{cfg: Config{Service: "svc"}},
			want: want{window: 10 * time.Second},
		},
		{
			name: "a negative window falls back to the default",
			args: args{cfg: Config{Service: "svc", Window: -time.Second}},
			want: want{window: 10 * time.Second},
		},
		{
			name: "an explicit window is kept",
			args: args{cfg: Config{Service: "svc", Window: 3 * time.Second}},
			want: want{window: 3 * time.Second},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(tt.args.cfg)
			require.NoError(t, err)

			assert.Equal(t, tt.want, want{window: p.cfg.Window})
		})
	}
}

func TestEnrich(t *testing.T) {
	type args struct {
		weights map[string]int64
	}
	type want struct {
		samples map[string]uint32
	}

	p := newTestProducer(t, Config{Service: "checkout-1", Window: 10 * time.Second})

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "nothing observed",
			args: args{weights: map[string]int64{}},
			want: want{samples: map[string]uint32{}},
		},
		{
			name: "one resolvable frame",
			args: args{weights: map[string]int64{"golang.org/x/text/language.Parse": 7}},
			want: want{samples: map[string]uint32{"golang.org/x/text/language.Parse": 7}},
		},
		{
			name: "closures fold into their enclosing function",
			args: args{weights: map[string]int64{
				"golang.org/x/text/language.Parse":            3,
				"golang.org/x/text/language.Parse.func1":      4,
				"golang.org/x/text/language.Parse.func1.2":    2,
				"golang.org/x/text/language.Parse.deferwrap1": 1,
			}},
			want: want{samples: map[string]uint32{"golang.org/x/text/language.Parse": 10}},
		},
		{
			name: "generic instantiations fold into the declared generic",
			args: args{weights: map[string]int64{
				"gopkg.in/yaml.v2.Do[go.shape.string]": 5,
				"gopkg.in/yaml.v2.Do[go.shape.int]":    6,
			}},
			want: want{samples: map[string]uint32{"gopkg.in/yaml.v2.Do": 11}},
		},
		{
			name: "escaped and unescaped module paths fold together",
			args: args{weights: map[string]int64{
				"gopkg.in/yaml%2ev2.(*Decoder).Decode": 4,
				"gopkg.in/yaml.v2.(*Decoder).Decode":   5,
			}},
			want: want{samples: map[string]uint32{"gopkg.in/yaml.v2.Decoder.Decode": 9}},
		},
		{
			name: "unresolvable frames are dropped, resolvable ones survive",
			args: args{weights: map[string]int64{
				"golang.org/x/text/language.Parse":  8,
				"gopkg.in/yaml.v2.glob..func1":      9,
				"gopkg.in/yaml.v2.init.0":           10,
				"type:.eq.[3]interface {}":          11,
				"github.com/nowhere/absent.Do":      12,
				"net/http.(*Transport).roundTrip":   13,
				"example.com/app/internal.Handler":  14,
				"golang.org/x/text/language.Parse2": 0,
			}},
			want: want{samples: map[string]uint32{
				"golang.org/x/text/language.Parse":  8,
				"net/http.Transport.roundTrip":      13,
				"example.com/app/internal.Handler":  14,
				"golang.org/x/text/language.Parse2": 0,
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events := p.enrich(rawWeights(tt.args.weights), vulncore.ObserverCPU)
			assert.Equal(t, tt.want, want{samples: samplesBySymbol(t, events)})
		})
	}
}

func TestEnrichStampsEverySelfContainedField(t *testing.T) {
	type args struct {
		cfg      Config
		weights  map[string]int64
		observer string
	}
	type want struct {
		events      int
		service     string
		symbol      string
		pkg         string
		module      string
		version     string
		samples     uint32
		windowMs    uint32
		goos        string
		goarch      string
		observer    string
		timestamped bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a resolvable frame carries service, module, version, platform and window",
			args: args{
				cfg:      Config{Service: "checkout-abc123", Window: 7500 * time.Millisecond},
				weights:  map[string]int64{"gopkg.in/yaml%2ev2.(*Decoder).Decode": 42},
				observer: vulncore.ObserverCPU,
			},
			want: want{
				events:      1,
				service:     "checkout-abc123",
				symbol:      "gopkg.in/yaml.v2.Decoder.Decode",
				pkg:         "gopkg.in/yaml.v2",
				module:      "gopkg.in/yaml.v2",
				version:     "2.2.2",
				samples:     42,
				windowMs:    7500,
				goos:        runtime.GOOS,
				goarch:      runtime.GOARCH,
				observer:    vulncore.ObserverCPU,
				timestamped: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, tt.args.cfg)

			before := time.Now()
			events := p.enrich(rawWeights(tt.args.weights), tt.args.observer)
			after := time.Now()

			got := want{events: len(events)}
			if len(events) == 1 {
				ev := events[0]
				got = want{
					events:      1,
					service:     ev.Service,
					symbol:      ev.Symbol,
					pkg:         ev.Package,
					module:      ev.Module,
					version:     ev.Version,
					samples:     ev.Samples,
					windowMs:    ev.WindowMs,
					goos:        ev.GOOS,
					goarch:      ev.GOARCH,
					observer:    ev.Observer,
					timestamped: !ev.Timestamp.Before(before) && !ev.Timestamp.After(after),
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEnrichDropsTheDevelMainModule(t *testing.T) {
	type args struct {
		mainVersion string
		weights     map[string]int64
	}
	type want struct {
		modules []string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "only the stdlib frame survives a (devel) main module",
			args: args{mainVersion: "(devel)", weights: map[string]int64{
				"example.com/app/internal.Handler": 99,
				"net/http.(*Transport).roundTrip":  5,
			}},
			want: want{modules: []string{vulncore.StdlibModule}},
		},
		{
			name: "a tagged main module is emitted alongside the stdlib frame",
			args: args{mainVersion: "v1.0.0", weights: map[string]int64{
				"example.com/app/internal.Handler": 99,
				"net/http.(*Transport).roundTrip":  5,
			}},
			want: want{modules: []string{"example.com/app", vulncore.StdlibModule}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Producer{
				cfg: Config{Service: "svc", Window: time.Second},
				resolver: resolve.New(&debug.BuildInfo{
					GoVersion: "go1.24.5",
					Main:      debug.Module{Path: "example.com/app", Version: tt.args.mainVersion},
				}),
				goos: "linux", goarch: "amd64",
			}

			var got want
			for _, ev := range p.enrich(rawWeights(tt.args.weights), vulncore.ObserverCPU) {
				got.modules = append(got.modules, ev.Module)
			}
			sort.Strings(got.modules)

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEnrichIsDeterministic(t *testing.T) {
	p := newTestProducer(t, Config{Service: "svc", Window: time.Second})

	weights := map[string]int64{
		"golang.org/x/text/language.Parse":       3,
		"golang.org/x/text/language.Parse.func1": 4,
		"gopkg.in/yaml.v2.Do[go.shape.string]":   5,
		"gopkg.in/yaml.v2.Do[go.shape.int]":      6,
		"net/http.(*Transport).roundTrip":        7,
	}

	first := samplesBySymbol(t, p.enrich(rawWeights(weights), vulncore.ObserverCPU))
	require.Len(t, first, 3)

	for i := 0; i < 50; i++ {
		got := samplesBySymbol(t, p.enrich(rawWeights(weights), vulncore.ObserverCPU))
		require.Equal(t, first, got)
	}
}

func TestEnrichFoldsOnIdentity(t *testing.T) {
	type args struct {
		frames   map[sample.RawFrame]sample.FrameWeight
		observer string
	}
	type want struct {
		events   int
		symbol   string
		samples  uint32
		observer string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an escaped symbol is canonicalised onto the event",
			args: args{observer: vulncore.ObserverGoroutine,
				frames: map[sample.RawFrame]sample.FrameWeight{
					{
						Function: "gopkg.in/yaml%2ev2.(*Decoder).Decode",
						File:     "gopkg.in/yaml.v2@v2.2.2/decode.go",
					}: {Weight: 4},
				}},
			want: want{
				events: 1, symbol: "gopkg.in/yaml.v2.Decoder.Decode", samples: 4,
				observer: vulncore.ObserverGoroutine,
			},
		},
		{
			name: "two instantiations of one generic fold into a single event",
			args: args{observer: vulncore.ObserverCPU,
				frames: map[sample.RawFrame]sample.FrameWeight{
					{Function: "gopkg.in/yaml.v2.Do[go.shape.string]", File: "a.go"}: {Weight: 5},
					{Function: "gopkg.in/yaml.v2.Do[go.shape.int]", File: "b.go"}:    {Weight: 6},
				}},
			want: want{
				events: 1, symbol: "gopkg.in/yaml.v2.Do", samples: 11,
				observer: vulncore.ObserverCPU,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{Service: "svc", Window: time.Second})
			events := p.enrich(tt.args.frames, tt.args.observer)

			got := want{events: len(events)}
			if len(events) == 1 {
				ev := events[0]
				got = want{
					events: 1, symbol: ev.Symbol, samples: ev.Samples,
					observer: ev.Observer,
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCaptureOnce(t *testing.T) {
	type args struct {
		window time.Duration
	}
	type want struct {
		events int
		err    string
	}

	tests := []struct {
		name  string
		args  args
		mocks func() observe.CPUProfiler
		want  want
	}{
		{
			name: "a window that observed known-vulnerable code",
			args: args{window: time.Millisecond},
			mocks: func() observe.CPUProfiler {
				return fixedProfiler{profile: profileWith(map[string]int64{
					"golang.org/x/text/language.Parse": 12,
					"gopkg.in/yaml.v2.Unmarshal":       8,
				})}
			},
			want: want{events: 2},
		},
		{
			name:  "a window that observed nothing",
			args:  args{window: time.Millisecond},
			mocks: func() observe.CPUProfiler { return fixedProfiler{profile: profileWith(nil)} },
			want:  want{events: 0},
		},
		{
			name: "the profiler refuses to start",
			args: args{window: time.Millisecond},
			mocks: func() observe.CPUProfiler {
				return errProfiler{err: errors.New("cpu profiling already in use")}
			},
			want: want{events: 0},
		},
		{
			name:  "the captured bytes are not a profile",
			args:  args{window: time.Millisecond},
			mocks: func() observe.CPUProfiler { return rawProfiler{data: []byte("not a pprof profile")} },
			want: want{
				err: "parse profile: parsing profile: unrecognized profile format",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{Service: "svc", Window: tt.args.window})
			p.profiler = tt.mocks()

			events, err := p.CaptureOnce(context.Background())

			got := want{events: len(events)}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCaptureOnceReturnsEarlyOnCancellation(t *testing.T) {
	type args struct {
		window    time.Duration
		cancelled bool
	}
	type want struct {
		returnedWithin5s bool
		err              string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an already-cancelled context cuts the window short",
			args: args{window: time.Hour, cancelled: true},
			want: want{returnedWithin5s: true},
		},
		{
			name: "a live context runs its window to completion",
			args: args{window: time.Millisecond, cancelled: false},
			want: want{returnedWithin5s: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{Service: "svc", Window: tt.args.window})
			p.profiler = fixedProfiler{profile: profileWith(map[string]int64{
				"golang.org/x/text/language.Parse": 1,
			})}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.args.cancelled {
				cancel()
			}

			errs := make(chan error, 1)
			go func() {
				_, err := p.CaptureOnce(ctx)
				errs <- err
			}()

			var got want
			select {
			case err := <-errs:
				got.returnedWithin5s = true
				if err != nil {
					got.err = err.Error()
				}
			case <-time.After(5 * time.Second):
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRun(t *testing.T) {
	type args struct {
		ctxTimeout time.Duration
	}
	type want struct {
		tracked bool
		err     string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "windows are folded into the table back to back until the context ends",
			args: args{ctxTimeout: 50 * time.Millisecond},
			want: want{tracked: true, err: "context deadline exceeded"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{Service: "svc", Window: time.Millisecond})
			p.profiler = fixedProfiler{profile: profileWith(map[string]int64{
				"golang.org/x/text/language.Parse": 1,
			})}

			ctx, cancel := context.WithTimeout(context.Background(), tt.args.ctxTimeout)
			defer cancel()

			err := p.Run(ctx)

			got := want{tracked: p.TrackedFrames() > 0}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRunDegradation(t *testing.T) {
	type args struct {
		window     time.Duration
		ctxTimeout time.Duration
		cancelled  bool
	}
	type want struct {
		cpuAvailable bool
		err          string
	}

	tests := []struct {
		name  string
		args  args
		mocks func() observe.CPUProfiler
		want  want
	}{
		{
			name:  "a window that observed nothing is not emitted",
			args:  args{window: time.Millisecond, ctxTimeout: 50 * time.Millisecond},
			mocks: func() observe.CPUProfiler { return fixedProfiler{profile: profileWith(nil)} },
			want:  want{cpuAvailable: true, err: "context deadline exceeded"},
		},
		{
			name:  "an already-cancelled context never reaches the profiler",
			args:  args{window: time.Hour, cancelled: true},
			mocks: func() observe.CPUProfiler { return errProfiler{err: errors.New("must not be reached")} },
			want:  want{cpuAvailable: true, err: "context canceled"},
		},
		{
			name: "an occupied CPU profiler degrades the tier without stopping the loop",
			args: args{window: time.Millisecond, ctxTimeout: 50 * time.Millisecond},
			mocks: func() observe.CPUProfiler {
				return errProfiler{err: errors.New("cpu profiling already in use")}
			},
			want: want{cpuAvailable: false, err: "context deadline exceeded"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{Service: "svc", Window: tt.args.window})
			p.profiler = tt.mocks()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.args.cancelled {
				cancel()
			} else {
				ctx, cancel = context.WithTimeout(context.Background(), tt.args.ctxTimeout)
				defer cancel()
			}

			err := p.Run(ctx)

			got := want{cpuAvailable: p.CPUAvailable()}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCPUAvailableReportsTheOccupiedSingleton(t *testing.T) {
	type args struct {
		captures int
	}
	type want struct {
		beforeCapture bool
		afterCapture  bool
		err           string
	}

	tests := []struct {
		name  string
		args  args
		mocks func() observe.CPUProfiler
		want  want
	}{
		{
			name:  "one refused capture flips the flag",
			args:  args{captures: 1},
			mocks: func() observe.CPUProfiler { return errProfiler{err: errors.New("cpu profiling already in use")} },
			want:  want{beforeCapture: true, afterCapture: false},
		},
		{
			name:  "a working profiler leaves the flag set",
			args:  args{captures: 1},
			mocks: func() observe.CPUProfiler { return fixedProfiler{profile: profileWith(nil)} },
			want:  want{beforeCapture: true, afterCapture: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{Service: "svc", Window: time.Millisecond})

			got := want{beforeCapture: p.CPUAvailable()}

			p.profiler = tt.mocks()
			for i := 0; i < tt.args.captures; i++ {
				if _, err := p.CaptureOnce(context.Background()); err != nil {
					got.err = err.Error()
				}
			}
			got.afterCapture = p.CPUAvailable()

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCaptureOnceAgainstTheRealProfiler(t *testing.T) {
	type args struct {
		window time.Duration
		burn   time.Duration
	}
	type want struct {
		firstErr           string
		secondErr          string
		everyEventComplete bool
		everyEventService  string
		everyEventWindowMs uint32
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "two windows back to back against the real runtime profiler",
			args: args{window: 300 * time.Millisecond, burn: 400 * time.Millisecond},
			want: want{
				everyEventComplete: true,
				everyEventService:  "svc",
				everyEventWindowMs: 300,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{Service: "svc", Window: tt.args.window})

			done := make(chan struct{})
			go func() {
				defer close(done)
				burnCPU(tt.args.burn)
			}()

			events, firstErr := p.CaptureOnce(context.Background())
			<-done

			second, secondErr := p.CaptureOnce(context.Background())

			got := want{
				everyEventComplete: true,
				everyEventService:  tt.want.everyEventService,
				everyEventWindowMs: tt.want.everyEventWindowMs,
			}
			if firstErr != nil {
				got.firstErr = firstErr.Error()
			}
			if secondErr != nil {
				got.secondErr = secondErr.Error()
			}
			for _, ev := range append(events, second...) {
				if ev.Symbol == "" || ev.Module == "" || ev.Version == "" {
					got.everyEventComplete = false
				}
				if ev.Service != tt.want.everyEventService {
					got.everyEventService = ev.Service
				}
				if ev.WindowMs != tt.want.everyEventWindowMs {
					got.everyEventWindowMs = ev.WindowMs
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

//go:noinline
func burnCPU(d time.Duration) {
	deadline := time.Now().Add(d)
	x := 0
	for time.Now().Before(deadline) {
		for i := 0; i < 1e5; i++ {
			x += i % 7
		}
	}
	_ = x
}

type fixedProfiler struct{ profile *profile.Profile }

func (f fixedProfiler) Start(w io.Writer) error { return f.profile.Write(w) }
func (fixedProfiler) Stop()                     {}

type rawProfiler struct{ data []byte }

func (r rawProfiler) Start(w io.Writer) error { _, err := w.Write(r.data); return err }
func (rawProfiler) Stop()                     {}

type errProfiler struct{ err error }

func (e errProfiler) Start(io.Writer) error { return e.err }
func (errProfiler) Stop()                   {}

func profileWith(weights map[string]int64) *profile.Profile {
	p := &profile.Profile{
		SampleType:    []*profile.ValueType{{Type: "samples", Unit: "count"}},
		PeriodType:    &profile.ValueType{Type: "cpu", Unit: "nanoseconds"},
		Period:        10_000_000,
		DurationNanos: int64(time.Second),
	}

	var id uint64
	for name, w := range weights {
		id++
		fn := &profile.Function{ID: id, Name: name}
		loc := &profile.Location{ID: id, Line: []profile.Line{{Function: fn}}}
		p.Function = append(p.Function, fn)
		p.Location = append(p.Location, loc)
		p.Sample = append(p.Sample, &profile.Sample{
			Location: []*profile.Location{loc},
			Value:    []int64{w},
		})
	}
	return p
}

func TestRuntimeCPUProfiler(t *testing.T) {
	type args struct {
		burn time.Duration
	}
	type want struct {
		startErr       string
		holdsSingleton bool
		parseErr       string
		hasSampleTypes bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the real profiler takes the singleton and writes a parseable profile",
			args: args{burn: 50 * time.Millisecond},
			want: want{holdsSingleton: true, hasSampleTypes: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			p := observe.RuntimeCPU{}

			var got want
			if err := p.Start(&buf); err != nil {
				got.startErr = err.Error()
			}
			got.holdsSingleton = pprof.StartCPUProfile(io.Discard) != nil

			burnCPU(tt.args.burn)
			p.Stop()

			prof, err := sample.ParseProfile(&buf)
			if err != nil {
				got.parseErr = err.Error()
			} else {
				got.hasSampleTypes = len(prof.SampleType) > 0
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func rawWeights(in map[string]int64) map[sample.RawFrame]sample.FrameWeight {
	out := make(map[sample.RawFrame]sample.FrameWeight, len(in))
	for name, w := range in {
		out[sample.RawFrame{Function: name, File: name + ".go"}] = sample.FrameWeight{Weight: w}
	}
	return out
}

type fakeSnapshotter struct {
	weights map[sample.RawFrame]sample.FrameWeight
	pause   time.Duration
	calls   int
	err     error
}

func (f *fakeSnapshotter) Snapshot(buf []runtime.StackRecord) (map[sample.RawFrame]sample.FrameWeight, []runtime.StackRecord, error) {
	f.calls++
	if f.pause > 0 {
		time.Sleep(f.pause)
	}
	if f.err != nil {
		return nil, buf, f.err
	}
	return f.weights, buf, nil
}

func TestCaptureOnceLabelsEachObserver(t *testing.T) {
	type args struct {
		cpuWeights      map[string]int64
		cpuUnavailable  bool
		goroutineWeight map[string]int64
	}
	type want struct {
		symbolByObserver map[string]string
		cpuAvailable     bool
		err              string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "both tiers producing, each event labelled with its observer",
			args: args{
				cpuWeights:      map[string]int64{"golang.org/x/text/language.Parse": 12},
				goroutineWeight: map[string]int64{"gopkg.in/yaml.v2.Unmarshal": 3},
			},
			want: want{
				symbolByObserver: map[string]string{
					vulncore.ObserverCPU:       "golang.org/x/text/language.Parse",
					vulncore.ObserverGoroutine: "gopkg.in/yaml.v2.Unmarshal",
				},
				cpuAvailable: true,
			},
		},
		{
			name: "the goroutine tier produces on its own when CPU is occupied",
			args: args{
				cpuUnavailable:  true,
				goroutineWeight: map[string]int64{"gopkg.in/yaml.v2.Unmarshal": 3},
			},
			want: want{
				symbolByObserver: map[string]string{
					vulncore.ObserverGoroutine: "gopkg.in/yaml.v2.Unmarshal",
				},
				cpuAvailable: false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{
				Service: "svc", Window: 20 * time.Millisecond,
				SnapshotInterval: 5 * time.Millisecond, MaxPause: time.Second,
			})
			p.interval = 5 * time.Millisecond
			p.snapshot = &fakeSnapshotter{weights: rawWeights(tt.args.goroutineWeight)}

			if tt.args.cpuUnavailable {
				p.profiler = errProfiler{err: errors.New("cpu profiling already in use")}
			} else {
				p.profiler = fixedProfiler{profile: profileWith(tt.args.cpuWeights)}
			}

			events, err := p.CaptureOnce(context.Background())

			got := want{symbolByObserver: map[string]string{}, cpuAvailable: p.CPUAvailable()}
			for _, ev := range events {
				got.symbolByObserver[ev.Observer] = ev.Symbol
			}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSnapshotIntervalBacksOffWhenItPausesTooLong(t *testing.T) {
	type args struct {
		baseInterval time.Duration
		maxPause     time.Duration
		window       time.Duration
		snapshotCost time.Duration
	}
	type want struct {
		lengthened      bool
		withinTheWindow bool
		err             string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a snapshot four times over budget lengthens the cadence",
			args: args{
				baseInterval: 5 * time.Millisecond, maxPause: time.Millisecond,
				window: 60 * time.Millisecond, snapshotCost: 4 * time.Millisecond,
			},
			want: want{lengthened: true, withinTheWindow: true},
		},
		{
			name: "a snapshot within budget leaves the cadence alone",
			args: args{
				baseInterval: 5 * time.Millisecond, maxPause: time.Second,
				window: 60 * time.Millisecond, snapshotCost: 0,
			},
			want: want{lengthened: false, withinTheWindow: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProducer(t, Config{
				Service: "svc", Window: tt.args.window,
				SnapshotInterval: tt.args.baseInterval, MaxPause: tt.args.maxPause,
			})
			p.interval = tt.args.baseInterval
			p.profiler = fixedProfiler{profile: profileWith(nil)}
			p.snapshot = &fakeSnapshotter{pause: tt.args.snapshotCost}

			_, err := p.CaptureOnce(context.Background())

			got := want{
				lengthened:      p.interval > tt.args.baseInterval,
				withinTheWindow: p.interval <= tt.args.window,
			}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func servingProducer(t *testing.T) (*Producer, *httptest.Server) {
	t.Helper()

	p, err := New(Config{
		Service:          "checkout",
		Window:           20 * time.Millisecond,
		SnapshotInterval: 5 * time.Millisecond,
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go p.Run(ctx) //nolint:errcheck // returns only ctx.Err()

	require.Eventually(t, func() bool { return p.TrackedFrames() > 0 },
		10*time.Second, 20*time.Millisecond)

	srv := httptest.NewServer(p.Handler())
	t.Cleanup(srv.Close)
	return p, srv
}

func readSnapshot(t *testing.T, url string, wantGzip bool) vulncore.Snapshot {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	if wantGzip {
		req.Header.Set("Accept-Encoding", "gzip")
	}

	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close() //nolint:errcheck

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Content-Type"), "text/plain")

	var body io.Reader = resp.Body
	if wantGzip {
		require.Equal(t, "gzip", resp.Header.Get("Content-Encoding"))
		gz, err := gzip.NewReader(resp.Body)
		require.NoError(t, err)
		defer gz.Close() //nolint:errcheck
		body = gz
	} else {
		require.Empty(t, resp.Header.Get("Content-Encoding"))
	}

	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(body)
	require.NoError(t, err)

	return snapshotFrom(t, families)
}

func snapshotFrom(t *testing.T, families map[string]*dto.MetricFamily) vulncore.Snapshot {
	t.Helper()

	var snap vulncore.Snapshot

	if info := families["vulnexec_producer_info"]; info != nil && len(info.Metric) == 1 {
		l := labelsOf(info.Metric[0])
		snap.Service, snap.Replica = l["service"], l["replica"]
		snap.BootID, snap.GOOS, snap.GOARCH = l["boot_id"], l["goos"], l["goarch"]
		snap.CPUAvailable = l["cpu_profiling"] == "true"
	}
	if w := families["vulnexec_window_seconds"]; w != nil && len(w.Metric) == 1 {
		snap.WindowMs = uint32(w.Metric[0].GetGauge().GetValue() * 1000)
	}

	samples := map[string]float64{}
	for _, m := range families["vulnexec_frame_samples_total"].GetMetric() {
		samples[frameKeyOf(m)] = m.GetCounter().GetValue()
	}
	for _, m := range families["vulnexec_frame_windows_total"].GetMetric() {
		l := labelsOf(m)
		snap.Frames = append(snap.Frames, vulncore.FrameCount{
			Symbol:   l["symbol"],
			Package:  l["package"],
			Module:   l["module"],
			Version:  l["version"],
			Observer: l["observer"],
			Windows:  uint64(m.GetCounter().GetValue()),
			Samples:  uint64(samples[frameKeyOf(m)]),
		})
	}

	return snap
}

func labelsOf(m *dto.Metric) map[string]string {
	out := make(map[string]string, len(m.GetLabel()))
	for _, lp := range m.GetLabel() {
		out[lp.GetName()] = lp.GetValue()
	}

	return out
}

func frameKeyOf(m *dto.Metric) string {
	l := labelsOf(m)

	return strings.Join([]string{l["symbol"], l["package"], l["module"], l["version"], l["observer"]}, "\x00")
}

func TestReadingDoesNotConsume(t *testing.T) {
	_, srv := servingProducer(t)

	first := readSnapshot(t, srv.URL, false)
	second := readSnapshot(t, srv.URL, false)

	require.NotEmpty(t, first.Frames)
	assert.Equal(t, first.BootID, second.BootID)

	byKey := map[string]uint64{}
	for _, f := range first.Frames {
		byKey[f.Symbol+"\x00"+f.Observer] = f.Windows
	}
	for _, f := range second.Frames {
		if before, ok := byKey[f.Symbol+"\x00"+f.Observer]; ok {
			assert.GreaterOrEqual(t, f.Windows, before)
		}
	}
}

func TestGzipIsNegotiatedNotForced(t *testing.T) {
	_, srv := servingProducer(t)

	plain := readSnapshot(t, srv.URL, false)
	zipped := readSnapshot(t, srv.URL, true)

	assert.Equal(t, plain.Service, zipped.Service)
	assert.Equal(t, plain.BootID, zipped.BootID)
	assert.NotEmpty(t, zipped.Frames)
}
