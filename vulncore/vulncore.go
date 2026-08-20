package vulncore

import "github.com/el10savio/vulnemetry/vulncore/wire"

type Frame = wire.Frame
type ExecEvent = wire.ExecEvent
type Hit = wire.Hit
type Snapshot = wire.Snapshot
type FrameCount = wire.FrameCount

const (
	StdlibModule = wire.StdlibModule

	ObserverCPU       = wire.ObserverCPU
	ObserverGoroutine = wire.ObserverGoroutine

	MatchSymbol  = wire.MatchSymbol
	MatchPackage = wire.MatchPackage

	MetricProducerInfo  = wire.MetricProducerInfo
	MetricWindowSeconds = wire.MetricWindowSeconds
	MetricFrameWindows  = wire.MetricFrameWindows
	MetricFrameSamples  = wire.MetricFrameSamples

	LabelSymbol   = wire.LabelSymbol
	LabelPackage  = wire.LabelPackage
	LabelModule   = wire.LabelModule
	LabelVersion  = wire.LabelVersion
	LabelObserver = wire.LabelObserver

	LabelService      = wire.LabelService
	LabelReplica      = wire.LabelReplica
	LabelBootID       = wire.LabelBootID
	LabelGOOS         = wire.LabelGOOS
	LabelGOARCH       = wire.LabelGOARCH
	LabelCPUProfiling = wire.LabelCPUProfiling
)

type (
	SnapshotBuilder = wire.SnapshotBuilder
	Labels          = wire.Labels
)

func FrameLabels() []string { return wire.FrameLabels() }

func InfoLabels() []string { return wire.InfoLabels() }

func NewSnapshotBuilder() *SnapshotBuilder { return wire.NewSnapshotBuilder() }

func WindowSeconds(windowMs uint32) float64 { return wire.WindowSeconds(windowMs) }

func WindowMillis(seconds float64) uint32 { return wire.WindowMillis(seconds) }
