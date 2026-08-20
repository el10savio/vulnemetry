package sample

import (
	"bytes"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parkedInHere(ready chan<- struct{}, release <-chan struct{}) {
	ready <- struct{}{}
	<-release
}

func parkInNamedFunction(t *testing.T, n int) func() {
	t.Helper()

	ready := make(chan struct{}, n)
	release := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			parkedInHere(ready, release)
		}()
	}
	for i := 0; i < n; i++ {
		<-ready
	}

	return func() {
		close(release)
		wg.Wait()
	}
}

func frameWeight(weights map[RawFrame]FrameWeight, function string) (RawFrame, FrameWeight, bool) {
	for rf, w := range weights {
		if rf.Function == function {
			return rf, w, true
		}
	}
	return RawFrame{}, FrameWeight{}, false
}

func TestGoroutineWeightsSeesBlockedGoroutines(t *testing.T) {
	type args struct {
		parked int
	}
	type want struct {
		observed bool
		weight   int64
		file     string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "four goroutines parked in the same function",
			args: args{parked: 4},
			want: want{observed: true, weight: 4, file: "goroutine_test.go"},
		},
		{
			name: "one goroutine parked in the same function",
			args: args{parked: 1},
			want: want{observed: true, weight: 1, file: "goroutine_test.go"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			release := parkInNamedFunction(t, tt.args.parked)
			defer release()

			weights, buf, err := GoroutineWeights(nil)
			require.NoError(t, err)
			require.NotEmpty(t, buf)

			var got want
			if rf, w, ok := frameWeight(weights,
				"github.com/el10savio/vulnemetry/vulnprofiler/sample.parkedInHere"); ok {
				got = want{
					observed: true,
					weight:   w.Weight,
					file:     filepath.Base(rf.File),
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func recurseAndPark(depth int, ready chan<- struct{}, release <-chan struct{}) {
	if depth > 0 {
		recurseAndPark(depth-1, ready, release)
		return
	}
	ready <- struct{}{}
	<-release
}

func TestGoroutineWeightsCountsOncePerGoroutine(t *testing.T) {
	type args struct {
		depth int
	}
	type want struct {
		observed bool
		weight   int64
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "recursing twelve deep on one goroutine counts once",
			args: args{depth: 12},
			want: want{observed: true, weight: 1},
		},
		{
			name: "no recursion at all counts once",
			args: args{depth: 0},
			want: want{observed: true, weight: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ready := make(chan struct{})
			release := make(chan struct{})

			var parked sync.WaitGroup
			parked.Add(1)
			defer parked.Wait()
			defer close(release)

			go func() {
				defer parked.Done()
				recurseAndPark(tt.args.depth, ready, release)
			}()
			<-ready

			weights, _, err := GoroutineWeights(nil)
			require.NoError(t, err)

			var got want
			if _, w, ok := frameWeight(weights,
				"github.com/el10savio/vulnemetry/vulnprofiler/sample.recurseAndPark"); ok {
				got = want{observed: true, weight: w.Weight}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGoroutineWeightsReusesItsBuffer(t *testing.T) {
	type args struct {
		rounds int
	}
	type want struct {
		everyRoundObserved bool
		bufferCarriedOver  bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "three further calls reuse the buffer from the first",
			args: args{rounds: 3},
			want: want{everyRoundObserved: true, bufferCarriedOver: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, buf, err := GoroutineWeights(nil)
			require.NoError(t, err)
			require.NotEmpty(t, buf)

			got := want{everyRoundObserved: true}

			grown := buf
			for i := 0; i < tt.args.rounds; i++ {
				var weights map[RawFrame]FrameWeight
				weights, grown, err = GoroutineWeights(grown)
				require.NoError(t, err)
				if len(weights) == 0 {
					got.everyRoundObserved = false
				}
			}
			got.bufferCarriedOver = len(grown) >= len(buf)

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGoroutineProfileGrowsAnUndersizedBuffer(t *testing.T) {
	type args struct {
		bufferSize int
	}
	type want struct {
		gotRecords       bool
		bufferGrew       bool
		recordsFitBuffer bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a one-slot buffer is grown rather than truncating the profile",
			args: args{bufferSize: 1},
			want: want{gotRecords: true, bufferGrew: true, recordsFitBuffer: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			records, buf, err := goroutineProfile(make([]runtime.StackRecord, tt.args.bufferSize))
			require.NoError(t, err)

			assert.Equal(t, tt.want, want{
				gotRecords:       len(records) > 0,
				bufferGrew:       len(buf) > tt.args.bufferSize,
				recordsFitBuffer: len(records) <= len(buf),
			})
		})
	}
}

func TestGoroutineWeightsAlwaysCarriesAFile(t *testing.T) {
	type args struct {
		buf []runtime.StackRecord
	}
	type want struct {
		sawFrames    bool
		everyHasFile bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "every observed frame carries a file",
			args: args{buf: nil},
			want: want{sawFrames: true, everyHasFile: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			weights, _, err := GoroutineWeights(tt.args.buf)
			require.NoError(t, err)

			got := want{sawFrames: len(weights) > 0, everyHasFile: true}
			for rf := range weights {
				if rf.File == "" {
					got.everyHasFile = false
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCPUWeightsRejectsAGoroutineProfile(t *testing.T) {
	type args struct {
		profileName string
	}
	type want struct {
		sampleType string
		err        string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a real goroutine profile is refused rather than misread",
			args: args{profileName: "goroutine"},
			want: want{
				sampleType: "goroutine",
				err: "profile is a goroutine profile, not a CPU profile; " +
					"its weights are wall-clock occupancy, not CPU time (use GoroutineWeights)",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			require.NoError(t, pprof.Lookup(tt.args.profileName).WriteTo(&buf, 0))

			p, err := ParseProfile(&buf)
			require.NoError(t, err)
			require.NotEmpty(t, p.SampleType)

			got := want{sampleType: p.SampleType[0].Type}
			if _, err := CPUWeights(p); err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}
