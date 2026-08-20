package wire

const (
	MetricProducerInfo  = "vulnexec_producer_info"
	MetricWindowSeconds = "vulnexec_window_seconds"
	MetricFrameWindows  = "vulnexec_frame_windows_total"
	MetricFrameSamples  = "vulnexec_frame_samples_total"

	LabelSymbol       = "symbol"
	LabelPackage      = "package"
	LabelModule       = "module"
	LabelVersion      = "version"
	LabelObserver     = "observer"
	LabelService      = "service"
	LabelReplica      = "replica"
	LabelBootID       = "boot_id"
	LabelGOOS         = "goos"
	LabelGOARCH       = "goarch"
	LabelCPUProfiling = "cpu_profiling"
)

func FrameLabels() []string {
	return []string{LabelSymbol, LabelPackage, LabelModule, LabelVersion, LabelObserver}
}

func InfoLabels() []string {
	return []string{LabelService, LabelReplica, LabelBootID, LabelGOOS, LabelGOARCH, LabelCPUProfiling}
}
