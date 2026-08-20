package sample

import (
	"bytes"
	"path/filepath"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/google/pprof/profile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fn(id uint64, name string) *profile.Function {
	return &profile.Function{ID: id, Name: name}
}

func byName(weights map[RawFrame]FrameWeight) map[string]int64 {
	out := make(map[string]int64, len(weights))
	for rf, w := range weights {
		out[rf.Function] = w.Weight
	}
	return out
}

func countProfile(stacks [][]*profile.Function, values ...int64) *profile.Profile {
	p := &profile.Profile{
		SampleType: []*profile.ValueType{{Type: "samples", Unit: "count"}},
	}
	for i, fns := range stacks {
		lines := make([]profile.Line, 0, len(fns))
		for _, f := range fns {
			if f != nil {
				p.Function = append(p.Function, f)
			}
			lines = append(lines, profile.Line{Function: f})
		}
		p.Location = append(p.Location, &profile.Location{ID: uint64(i + 1), Line: lines})
	}
	for _, v := range values {
		p.Sample = append(p.Sample, &profile.Sample{Location: p.Location, Value: []int64{v}})
	}
	return p
}

func TestCPUWeights(t *testing.T) {
	type args struct {
		profile *profile.Profile
	}
	type want struct {
		weights map[string]int64
		err     string
	}

	var (
		inner   = fn(1, "golang.org/x/text/language.Parse")
		middle  = fn(2, "golang.org/x/text/language.parseTag")
		outer   = fn(3, "main.handle")
		recurse = fn(1, "main.recurse")
		named   = fn(1, "example.com/m.Real")
		unnamed = fn(2, "")
	)

	inlined := &profile.Profile{
		SampleType: []*profile.ValueType{
			{Type: "samples", Unit: "count"},
			{Type: "cpu", Unit: "nanoseconds"},
		},
		Function: []*profile.Function{inner, middle, outer},
		Location: []*profile.Location{
			{ID: 1, Line: []profile.Line{{Function: inner}, {Function: middle}}},
			{ID: 2, Line: []profile.Line{{Function: outer}}},
		},
	}
	inlined.Sample = []*profile.Sample{{
		Location: []*profile.Location{inlined.Location[0], inlined.Location[1]},
		Value:    []int64{7, 70000000},
	}}

	recursive := countProfile([][]*profile.Function{{recurse}}, 3)
	recursive.Sample[0].Location = []*profile.Location{
		recursive.Location[0], recursive.Location[0], recursive.Location[0],
	}

	shortValues := &profile.Profile{
		SampleType: []*profile.ValueType{
			{Type: "cpu", Unit: "nanoseconds"},
			{Type: "samples", Unit: "count"},
		},
		Function: []*profile.Function{named},
		Location: []*profile.Location{{ID: 1, Line: []profile.Line{{Function: named}}}},
	}
	shortValues.Sample = []*profile.Sample{{Location: shortValues.Location, Value: []int64{5}}}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "an inlined leaf frame is preserved alongside its callers",
			args: args{profile: inlined},
			want: want{weights: map[string]int64{
				"golang.org/x/text/language.Parse":    7,
				"golang.org/x/text/language.parseTag": 7,
				"main.handle":                         7,
			}},
		},
		{
			name: "a recursive frame counts once per sample, not once per occurrence",
			args: args{profile: recursive},
			want: want{weights: map[string]int64{"main.recurse": 3}},
		},
		{
			name: "a sample with zero weight contributes nothing",
			args: args{profile: countProfile([][]*profile.Function{{named}}, 0)},
			want: want{weights: map[string]int64{}},
		},
		{
			name: "a sample with too few values is skipped, not indexed past",
			args: args{profile: shortValues},
			want: want{weights: map[string]int64{}},
		},
		{
			name: "a line with no function is skipped",
			args: args{profile: countProfile([][]*profile.Function{{nil, named}}, 4)},
			want: want{weights: map[string]int64{"example.com/m.Real": 4}},
		},
		{
			name: "a function with an empty name is skipped",
			args: args{profile: countProfile([][]*profile.Function{{unnamed, named}}, 4)},
			want: want{weights: map[string]int64{"example.com/m.Real": 4}},
		},
		{
			name: "weights sum across samples",
			args: args{profile: countProfile([][]*profile.Function{{named}}, 3, 4)},
			want: want{weights: map[string]int64{"example.com/m.Real": 7}},
		},
		{
			name: "a profile with no samples yields no weights",
			args: args{profile: &profile.Profile{
				SampleType: []*profile.ValueType{{Type: "samples", Unit: "count"}},
			}},
			want: want{weights: map[string]int64{}},
		},
		{
			name: "a profile declaring no sample types at all is refused",
			args: args{profile: &profile.Profile{}},
			want: want{err: "profile has no sample types"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			weights, err := CPUWeights(tt.args.profile)

			var got want
			if err != nil {
				got.err = err.Error()
			} else {
				got.weights = byName(weights)
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCPUWeightsOnRealProfile(t *testing.T) {
	type args struct {
		burn time.Duration
	}
	type want struct {
		sawBurnCPU bool
		file       string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a function that really burned CPU appears with its source file",
			args: args{burn: 200 * time.Millisecond},
			want: want{sawBurnCPU: true, file: "profile_test.go"},
		},
	}

	const target = "github.com/el10savio/vulnemetry/vulnprofiler/sample.burnCPU"

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			require.NoError(t, pprof.StartCPUProfile(&buf))
			burnCPU(tt.args.burn)
			pprof.StopCPUProfile()

			p, err := ParseProfile(&buf)
			require.NoError(t, err)

			weights, err := CPUWeights(p)
			require.NoError(t, err)
			require.NotEmpty(t, weights)

			var got want
			for rf := range weights {
				if rf.Function != target {
					continue
				}
				got = want{
					sawBurnCPU: true,
					file:       filepath.Base(rf.File),
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSampleValueIndex(t *testing.T) {
	type args struct {
		sampleType []*profile.ValueType
	}
	type want struct {
		index int
		err   string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the standard CPU profile shape puts the count first",
			args: args{sampleType: []*profile.ValueType{
				{Type: "samples", Unit: "count"},
				{Type: "cpu", Unit: "nanoseconds"},
			}},
			want: want{index: 0},
		},
		{
			name: "the count column is found wherever it sits",
			args: args{sampleType: []*profile.ValueType{
				{Type: "cpu", Unit: "nanoseconds"},
				{Type: "samples", Unit: "count"},
			}},
			want: want{index: 1},
		},
		{
			name: "no count column falls back to the first",
			args: args{sampleType: []*profile.ValueType{{Type: "alloc_space", Unit: "bytes"}}},
			want: want{index: 0},
		},
		{
			name: "a samples type in the wrong unit is not the count column",
			args: args{sampleType: []*profile.ValueType{{Type: "samples", Unit: "nanoseconds"}}},
			want: want{index: 0},
		},
		{
			name: "a profile declaring no sample types at all is an error",
			args: args{sampleType: nil},
			want: want{err: "profile has no sample types"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			index, err := sampleValueIndex(&profile.Profile{SampleType: tt.args.sampleType})

			got := want{index: index}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseProfile(t *testing.T) {
	type args struct {
		in []byte
	}
	type want struct {
		parsed bool
		err    string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "not a profile at all",
			args: args{in: []byte("definitely not a pprof profile")},
			want: want{err: "parse profile: parsing profile: unrecognized profile format"},
		},
		{
			name: "empty input",
			args: args{in: nil},
			want: want{err: "parse profile: parsing profile: empty input file"},
		},
		{
			name: "truncated gzip header",
			args: args{in: []byte{0x1f, 0x8b, 0x08}},
			want: want{err: "parse profile: decompressing profile: unexpected EOF"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParseProfile(bytes.NewReader(tt.args.in))

			got := want{parsed: p != nil}
			if err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCPUWeightsIsDeterministic(t *testing.T) {
	a := fn(1, "example.com/m.A")
	b := fn(2, "example.com/m.B")
	c := fn(3, "example.com/m.C")

	build := func() *profile.Profile {
		p := &profile.Profile{
			SampleType: []*profile.ValueType{{Type: "samples", Unit: "count"}},
			Function:   []*profile.Function{a, b, c},
			Location: []*profile.Location{
				{ID: 1, Line: []profile.Line{{Function: a}, {Function: b}}},
				{ID: 2, Line: []profile.Line{{Function: c}}},
			},
		}
		p.Sample = []*profile.Sample{
			{Location: []*profile.Location{p.Location[0], p.Location[1]}, Value: []int64{2}},
			{Location: []*profile.Location{p.Location[0]}, Value: []int64{3}},
		}
		return p
	}

	first, err := CPUWeights(build())
	require.NoError(t, err)
	require.Equal(t, map[string]int64{
		"example.com/m.A": 5, "example.com/m.B": 5, "example.com/m.C": 2,
	}, byName(first))

	for i := 0; i < 50; i++ {
		got, err := CPUWeights(build())
		require.NoError(t, err)
		require.Equal(t, first, got)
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
