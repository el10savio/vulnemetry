package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/prometheus/client_golang/api"
	v1 "github.com/prometheus/client_golang/api/prometheus/v1"
	"github.com/prometheus/common/model"
)

const queryTimeout = 15 * time.Second

type promRowReader struct {
	api      v1.API
	baseline map[string]float64
}

func newPromRowReader(base string) (*promRowReader, error) {
	client, err := api.NewClient(api.Config{
		Address: strings.TrimSuffix(base, "/"),
		Client:  &http.Client{Timeout: queryTimeout},
	})
	if err != nil {
		return nil, fmt.Errorf("prometheus address %q: %w", base, err)
	}

	return &promRowReader{api: v1.NewAPI(client)}, nil
}

type promSample struct {
	labels map[string]string
	value  float64
}

func (r *promRowReader) query(ctx context.Context, expr string) ([]promSample, error) {
	val, warnings, err := r.api.Query(ctx, expr, time.Now())
	if err != nil {
		return nil, fmt.Errorf("query prometheus: %w", err)
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "fleet: prometheus warned on %q: %s\n", expr, w)
	}

	vec, ok := val.(model.Vector)
	if !ok {
		return nil, fmt.Errorf("query prometheus: %q returned %s, want a vector", expr, val.Type())
	}

	return samplesOf(vec), nil
}

func samplesOf(vec model.Vector) []promSample {
	out := make([]promSample, 0, len(vec))
	for _, s := range vec {
		if s == nil {
			continue
		}
		out = append(out, promSample{labels: labelsOf(s.Metric), value: float64(s.Value)})
	}

	return out
}

func labelsOf(m model.Metric) map[string]string {
	out := make(map[string]string, len(m))
	for name, value := range m {
		out[string(name)] = string(value)
	}

	return out
}

func maxByFleetKey(metric string) string {
	return "max by (service, replica, osv_id, symbol, package, module, version, severity, match_kind, observer) (" +
		metric + ")"
}

func fingerprint(l map[string]string) string {
	return strings.Join([]string{
		l["service"], l["replica"], l["osv_id"], l["symbol"], l["package"],
		l["module"], l["version"], l["severity"], l["match_kind"], l["observer"],
	}, "\x00")
}

func (r *promRowReader) Count(ctx context.Context) (uint64, error) {
	samples, err := r.query(ctx, maxByFleetKey("vulnexec_hits_total"))
	if err != nil {
		return 0, err
	}

	current := weigh(samples)

	if r.baseline == nil {
		r.baseline = current
		return 0, nil
	}

	var total float64
	for fp, v := range current {
		if delta := v - r.baseline[fp]; delta > 0 {
			total += delta
		}
	}

	return uint64(total), nil
}

func weigh(samples []promSample) map[string]float64 {
	out := make(map[string]float64, len(samples))
	for _, s := range samples {
		out[fingerprint(s.labels)] += s.value
	}

	return out
}

func (r *promRowReader) Rows(ctx context.Context) ([]hit, error) {
	found, err := r.query(ctx, maxByFleetKey("vulnexec_hits_total"))
	if err != nil {
		return nil, err
	}
	samples, err := r.query(ctx, maxByFleetKey("vulnexec_samples_total"))
	if err != nil {
		return nil, err
	}

	weight := weigh(samples)

	out := make([]hit, 0, len(found))
	for _, s := range found {
		out = append(out, rowOf(s.labels, weight))
	}

	return out, nil
}

func rowOf(l map[string]string, weight map[string]float64) hit {
	return hit{
		Service:   l["service"],
		Replica:   l["replica"],
		OSVID:     l["osv_id"],
		Symbol:    l["symbol"],
		Package:   l["package"],
		Module:    l["module"],
		Version:   l["version"],
		Severity:  l["severity"],
		MatchKind: l["match_kind"],
		Samples:   uint32(weight[fingerprint(l)]),
		Observer:  l["observer"],
	}
}

func (r *promRowReader) Ready(ctx context.Context) (bool, error) {
	samples, err := r.query(ctx, "sum(vulnexec_frames_read_total)")
	if err != nil {
		return false, err
	}

	return len(samples) > 0 && samples[0].value > 0, nil
}
