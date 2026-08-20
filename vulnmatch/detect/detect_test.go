package detect

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

func detectEvent(module, version, pkg, symbol string) vulncore.ExecEvent {
	return vulncore.ExecEvent{
		Timestamp: time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC),
		Service:   "checkout-7", Module: module, Version: version,
		Package: pkg, Symbol: symbol, Samples: 9, WindowMs: 10000,
		GOOS: "linux", GOARCH: "amd64",
	}
}

func hitOSVIDs(hits []vulncore.Hit) []string {
	var ids []string
	for _, h := range hits {
		ids = append(ids, h.OSVID)
	}
	return ids
}

func hitSymbols(hits []vulncore.Hit) []string {
	var symbols []string
	for _, h := range hits {
		symbols = append(symbols, h.Symbol)
	}
	return symbols
}

func TestDetectorSourceStates(t *testing.T) {
	type args struct {
		events []vulncore.ExecEvent
	}
	type want struct {
		hits      int
		hasSource bool
	}

	events := []vulncore.ExecEvent{
		detectEvent("golang.org/x/text", "0.3.6", "golang.org/x/text/language",
			"golang.org/x/text/language.Parse"),
	}

	tests := []struct {
		name  string
		args  args
		mocks func(t *testing.T) *Detector
		want  want
	}{
		{
			name:  "no source at all yields no findings rather than a panic",
			args:  args{events: events},
			mocks: func(*testing.T) *Detector { return New(nil) },
			want:  want{hits: 0, hasSource: false},
		},
		{
			name:  "a zero-value detector is equally inert",
			args:  args{events: events},
			mocks: func(*testing.T) *Detector { return &Detector{} },
			want:  want{hits: 0, hasSource: false},
		},
		{
			name: "empty batch never queries the source",
			args: args{events: nil},
			mocks: func(t *testing.T) *Detector {
				src := NewMockSource(gomock.NewController(t))
				src.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).Times(0)
				return New(src)
			},
			want: want{hits: 0, hasSource: true},
		},
		{
			name: "unreachable source reports nothing, not an error",
			args: args{events: events},
			mocks: func(t *testing.T) *Detector {
				src := NewMockSource(gomock.NewController(t))
				src.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).
					Return(nil, errors.New("postgres: connection refused"))
				return New(src)
			},
			want: want{hits: 0, hasSource: true},
		},
		{
			name: "source that knows of no affected modules reports nothing",
			args: args{events: events},
			mocks: func(t *testing.T) *Detector {
				src := NewMockSource(gomock.NewController(t))
				src.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).
					Return(map[string][]osv.Record{}, nil)
				return New(src)
			},
			want: want{hits: 0, hasSource: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := tt.mocks(t)

			assert.Equal(t, tt.want, want{
				hits:      len(d.Detect(context.Background(), tt.args.events)),
				hasSource: d.Source() != nil,
			})
		})
	}
}

func TestDetectBatchesModulesIntoOneSourceCall(t *testing.T) {
	type args struct {
		events []vulncore.ExecEvent
	}
	type want struct {
		sourceCalls int
		modules     []string
	}

	textParse := detectEvent("golang.org/x/text", "0.3.6",
		"golang.org/x/text/language", "golang.org/x/text/language.Parse")
	textMustParse := detectEvent("golang.org/x/text", "0.3.6",
		"golang.org/x/text/language", "golang.org/x/text/language.MustParse")
	textCompose := detectEvent("golang.org/x/text", "0.3.6",
		"golang.org/x/text/language", "golang.org/x/text/language.Compose")
	yamlUnmarshal := detectEvent("gopkg.in/yaml.v2", "2.2.2",
		"gopkg.in/yaml.v2", "gopkg.in/yaml.v2.Unmarshal")

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "repeated modules collapse into a single batched call",
			args: args{events: []vulncore.ExecEvent{textParse, textMustParse, yamlUnmarshal, textCompose}},
			want: want{sourceCalls: 1, modules: []string{"golang.org/x/text", "gopkg.in/yaml.v2"}},
		},
		{
			name: "a single event still queries once",
			args: args{events: []vulncore.ExecEvent{textParse}},
			want: want{sourceCalls: 1, modules: []string{"golang.org/x/text"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got want

			src := NewMockSource(gomock.NewController(t))
			src.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).
				DoAndReturn(func(_ context.Context, modules []string) (map[string][]osv.Record, error) {
					got.sourceCalls++
					got.modules = modules
					return map[string][]osv.Record{}, nil
				}).AnyTimes()

			New(src).Detect(context.Background(), tt.args.events)

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDetectBuildsSelfContainedHits(t *testing.T) {
	type args struct {
		event   vulncore.ExecEvent
		records map[string][]osv.Record
	}
	type want struct {
		hits []vulncore.Hit
	}

	ev := detectEvent("golang.org/x/text", "0.3.6",
		"golang.org/x/text/language", "golang.org/x/text/language.Parse")

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a symbol-level match carries the whole row",
			args: args{event: ev, records: map[string][]osv.Record{
				"golang.org/x/text": {{
					OSVID:    "GO-2021-0113",
					Severity: "HIGH",
					Module:   "golang.org/x/text",
					Ranges: []osv.Range{{Type: "SEMVER",
						Events: []osv.RangeEvent{{Introduced: "0"}, {Fixed: "0.3.7"}}}},
					Imports: []osv.Import{{
						Path:    "golang.org/x/text/language",
						Symbols: []string{"Parse", "MustParse"},
					}},
				}},
			}},
			want: want{hits: []vulncore.Hit{{
				Timestamp: ev.Timestamp,
				Service:   "checkout-7",
				OSVID:     "GO-2021-0113",
				Symbol:    "golang.org/x/text/language.Parse",
				Package:   "golang.org/x/text/language",
				Module:    "golang.org/x/text",
				Version:   "0.3.6",
				Severity:  "HIGH",
				MatchKind: vulncore.MatchSymbol,
				Samples:   9,
			}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := NewMockSource(gomock.NewController(t))
			src.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).Return(tt.args.records, nil)

			assert.Equal(t, tt.want, want{
				hits: New(src).Detect(context.Background(), []vulncore.ExecEvent{tt.args.event}),
			})
		})
	}
}

func TestDetectStampsMissingTimestamps(t *testing.T) {
	type args struct {
		eventTimestamp time.Time
	}
	type want struct {
		hits            int
		keepsEventStamp bool
		stampedAtDetect bool
	}

	eventStamp := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a missing timestamp is stamped during the call",
			args: args{eventTimestamp: time.Time{}},
			want: want{hits: 1, keepsEventStamp: false, stampedAtDetect: true},
		},
		{
			name: "a timestamp the producer set is carried through untouched",
			args: args{eventTimestamp: eventStamp},
			want: want{hits: 1, keepsEventStamp: true, stampedAtDetect: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := detectEvent("m", "1.0.0", "m", "m.F")
			ev.Timestamp = tt.args.eventTimestamp

			src := NewMockSource(gomock.NewController(t))
			src.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).Return(map[string][]osv.Record{
				"m": {{OSVID: "GO-TEST-0001", Module: "m",
					Ranges: []osv.Range{{Events: []osv.RangeEvent{{Introduced: "0"}}}}}},
			}, nil)

			before := time.Now()
			hits := New(src).Detect(context.Background(), []vulncore.ExecEvent{ev})
			after := time.Now()

			got := want{hits: len(hits)}
			if len(hits) == 1 {
				stamp := hits[0].Timestamp
				got.keepsEventStamp = stamp.Equal(tt.args.eventTimestamp)
				got.stampedAtDetect = !stamp.Before(before) && !stamp.After(after)
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDetectPreservesEventOrder(t *testing.T) {
	type args struct {
		events []vulncore.ExecEvent
	}
	type want struct {
		symbols []string
	}

	open := []osv.Range{{Events: []osv.RangeEvent{{Introduced: "0"}}}}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "hits come back in the order the events arrived",
			args: args{events: []vulncore.ExecEvent{
				detectEvent("a", "1.0.0", "a", "a.First"),
				detectEvent("b", "1.0.0", "b", "b.Second"),
				detectEvent("a", "1.0.0", "a", "a.Third"),
			}},
			want: want{symbols: []string{"a.First", "b.Second", "a.Third"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := NewMockSource(gomock.NewController(t))
			src.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).Return(map[string][]osv.Record{
				"a": {{OSVID: "GO-A-0001", Module: "a", Ranges: open}},
				"b": {{OSVID: "GO-B-0001", Module: "b", Ranges: open}},
			}, nil)

			hits := New(src).Detect(context.Background(), tt.args.events)
			assert.Equal(t, tt.want, want{symbols: hitSymbols(hits)})
		})
	}
}

func TestDetectEmitsOneHitPerMatchingEntry(t *testing.T) {
	type args struct {
		records map[string][]osv.Record
	}
	type want struct {
		osvIDs []string
	}

	open := []osv.Range{{Events: []osv.RangeEvent{{Introduced: "0"}}}}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "three advisories on one module produce three hits",
			args: args{records: map[string][]osv.Record{
				"gopkg.in/yaml.v2": {
					{OSVID: "GO-2020-0036", Module: "gopkg.in/yaml.v2", Severity: "HIGH", Ranges: open},
					{OSVID: "GO-2021-0061", Module: "gopkg.in/yaml.v2", Severity: "MODERATE", Ranges: open},
					{OSVID: "GO-2022-0956", Module: "gopkg.in/yaml.v2", Severity: osv.SeverityUnknown, Ranges: open},
				},
			}},
			want: want{osvIDs: []string{"GO-2020-0036", "GO-2021-0061", "GO-2022-0956"}},
		},
		{
			name: "one advisory produces one hit",
			args: args{records: map[string][]osv.Record{
				"gopkg.in/yaml.v2": {
					{OSVID: "GO-2020-0036", Module: "gopkg.in/yaml.v2", Severity: "HIGH", Ranges: open},
				},
			}},
			want: want{osvIDs: []string{"GO-2020-0036"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := NewMockSource(gomock.NewController(t))
			src.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).Return(tt.args.records, nil)

			hits := New(src).Detect(context.Background(), []vulncore.ExecEvent{
				detectEvent("gopkg.in/yaml.v2", "2.2.2", "gopkg.in/yaml.v2", "gopkg.in/yaml.v2.Unmarshal"),
			})

			assert.Equal(t, tt.want, want{osvIDs: hitOSVIDs(hits)})
		})
	}
}

func TestSetSourceSwapsWhatTheNextDetectSees(t *testing.T) {
	type args struct {
		beforeRecords map[string][]osv.Record
		afterRecords  map[string][]osv.Record
	}
	type want struct {
		beforeIDs   []string
		afterIDs    []string
		sourceIsNew bool
	}

	open := []osv.Range{{Events: []osv.RangeEvent{{Introduced: "0"}}}}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a refreshed source reports what the old one did not know",
			args: args{
				beforeRecords: map[string][]osv.Record{},
				afterRecords: map[string][]osv.Record{
					"m": {{OSVID: "GO-NEW-0001", Module: "m", Ranges: open}},
				},
			},
			want: want{beforeIDs: nil, afterIDs: []string{"GO-NEW-0001"}, sourceIsNew: true},
		},
		{
			name: "swapping to an equally empty source changes nothing",
			args: args{
				beforeRecords: map[string][]osv.Record{},
				afterRecords:  map[string][]osv.Record{},
			},
			want: want{beforeIDs: nil, afterIDs: nil, sourceIsNew: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			ev := detectEvent("m", "1.0.0", "m", "m.F")

			before := NewMockSource(ctrl)
			before.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).Return(tt.args.beforeRecords, nil)

			after := NewMockSource(ctrl)
			after.EXPECT().RecordsFor(gomock.Any(), gomock.Any()).Return(tt.args.afterRecords, nil)

			d := New(before)
			got := want{beforeIDs: hitOSVIDs(d.Detect(context.Background(), []vulncore.ExecEvent{ev}))}

			d.SetSource(after)
			got.sourceIsNew = d.Source() == after
			got.afterIDs = hitOSVIDs(d.Detect(context.Background(), []vulncore.ExecEvent{ev}))

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDetectorIsSafeUnderConcurrentSourceSwaps(t *testing.T) {
	events := []vulncore.ExecEvent{detectEvent("m", "1.0.0", "m", "m.F")}
	open := []osv.Range{{Events: []osv.RangeEvent{{Introduced: "0"}}}}

	newSrc := func(id string) osv.Source {
		return &stubSource{records: map[string][]osv.Record{
			"m": {{OSVID: id, Module: "m", Ranges: open}},
		}}
	}

	d := New(newSrc("GO-INITIAL-0001"))

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					hits := d.Detect(context.Background(), events)
					require.Len(t, hits, 1)
				}
			}
		}()
	}

	for i := 0; i < 200; i++ {
		d.SetSource(newSrc("GO-REFRESHED-0001"))
	}
	close(stop)
	wg.Wait()
}

type stubSource struct{ records map[string][]osv.Record }

func (s *stubSource) RecordsFor(context.Context, []string) (map[string][]osv.Record, error) {
	return s.records, nil
}
func (s *stubSource) Entries(context.Context) (int, error) { return len(s.records), nil }
