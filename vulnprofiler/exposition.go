package vulnprofiler

// Prometheus exposition conventions

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/el10savio/vulnemetry/vulncore"
)

var (
	frameLabels = vulncore.FrameLabels()
	infoLabels  = vulncore.InfoLabels()
)

var (
	windowsDesc = prometheus.NewDesc(vulncore.MetricFrameWindows,
		"Windows in which this function was observed executing, cumulative for the process lifetime.",
		frameLabels, nil)

	samplesDesc = prometheus.NewDesc(vulncore.MetricFrameSamples,
		"Observed weight for this function, cumulative for the process lifetime. Never sum across observer.",
		frameLabels, nil)

	infoDesc = prometheus.NewDesc(vulncore.MetricProducerInfo,
		"Identity of the producing process. boot_id changes on restart, which is how cumulative counters returning to zero is told from counters going down. "+
			"cpu_profiling is false when only the goroutine observer is running, which means this process sees less than one where it is true.",
		infoLabels, nil)

	windowDesc = prometheus.NewDesc(vulncore.MetricWindowSeconds,
		"Length of one observation window in seconds.", nil, nil)
)

type Collector struct{ p *Producer }

func (p *Producer) Collector() *Collector { return &Collector{p: p} }

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- windowsDesc
	ch <- samplesDesc
	ch <- infoDesc
	ch <- windowDesc
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	snap := c.p.Snapshot()

	ch <- prometheus.MustNewConstMetric(infoDesc, prometheus.GaugeValue, 1,
		snap.Service, snap.Replica, snap.BootID, snap.GOOS, snap.GOARCH,
		strconv.FormatBool(snap.CPUAvailable))
	ch <- prometheus.MustNewConstMetric(windowDesc, prometheus.GaugeValue,
		vulncore.WindowSeconds(snap.WindowMs))

	for _, f := range snap.Frames {
		labels := []string{f.Symbol, f.Package, f.Module, f.Version, f.Observer}

		ch <- prometheus.MustNewConstMetric(windowsDesc, prometheus.CounterValue, float64(f.Windows), labels...)
		ch <- prometheus.MustNewConstMetric(samplesDesc, prometheus.CounterValue, float64(f.Samples), labels...)
	}
}

var _ prometheus.Collector = (*Collector)(nil)

func (p *Producer) Registry() *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(p.Collector())

	return reg
}
