package observe

import (
	"io"
	"runtime"
	"runtime/pprof"

	"github.com/el10savio/vulnemetry/vulnprofiler/sample"
)

type CPUProfiler interface {
	Start(w io.Writer) error
	Stop()
}

type Snapshotter interface {
	Snapshot(buf []runtime.StackRecord) (map[sample.RawFrame]sample.FrameWeight, []runtime.StackRecord, error)
}

type RuntimeCPU struct{}

func (RuntimeCPU) Start(w io.Writer) error { return pprof.StartCPUProfile(w) }
func (RuntimeCPU) Stop()                   { pprof.StopCPUProfile() }

type RuntimeGoroutines struct{}

func (RuntimeGoroutines) Snapshot(buf []runtime.StackRecord) (map[sample.RawFrame]sample.FrameWeight, []runtime.StackRecord, error) {
	return sample.GoroutineWeights(buf)
}
