package srv

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/el10savio/vulnemetry/vulncore"
)

const (
	ingestRoute = "POST /v1/metrics"

	upMetric     = "up"
	instanceAttr = "service.instance.id"

	defaultMaxBody = 64 << 20

	shutdownGrace     = 5 * time.Second
	readHeaderTimeout = 10 * time.Second
)

var errNotJSON = errors.New(
	"expected content-type application/json: this receiver reads OTLP/JSON, " +
		"so the sending exporter needs encoding: json")

type Snapshots interface {
	Accept(ctx context.Context, target string, scraped time.Time, up *bool, snap vulncore.Snapshot)
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	body, err := s.body(w, r)
	if err != nil {
		s.refuse(w, err)

		return
	}
	defer body.Close() //nolint:errcheck

	var req exportRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		s.refuse(w, fmt.Errorf("read export: %w", err))

		return
	}

	if !s.reading.Swap(true) {
		s.log.Info("exports are being read again")
	}

	s.apply(context.WithoutCancel(r.Context()), &req)

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func (s *Server) body(w http.ResponseWriter, r *http.Request) (io.ReadCloser, error) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return nil, errNotJSON
	}

	body := http.MaxBytesReader(w, r.Body, s.maxBody)
	if !strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		return body, nil
	}

	zr, err := gzip.NewReader(body)
	if err != nil {
		return nil, fmt.Errorf("read gzip export: %w", err)
	}

	return capped{Reader: io.LimitReader(zr, s.maxBody), Closer: zr}, nil
}

type capped struct {
	io.Reader
	io.Closer
}

func (s *Server) refuse(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest

	var tooBig *http.MaxBytesError
	switch {
	case errors.Is(err, errNotJSON):
		status = http.StatusUnsupportedMediaType
	case errors.As(err, &tooBig):
		status = http.StatusRequestEntityTooLarge
	}

	if s.reading.Swap(false) {
		s.log.Warn("exports are being refused",
			"status", status,
			"err", err,
			"impact", "none to the fleet — nothing was applied; if this is the fleet's "+
				"own sender then it is misconfigured and no producer is being read")
	}

	http.Error(w, err.Error(), status)
}

func (s *Server) apply(ctx context.Context, req *exportRequest) {
	for i := range req.ResourceMetrics {
		sc := readResource(&req.ResourceMetrics[i])
		s.deps.Snapshots.Accept(ctx, sc.target, sc.at, sc.up, sc.build.Snapshot())
	}
}

type scrape struct {
	target string
	at     time.Time
	up     *bool
	build  *vulncore.SnapshotBuilder
}

func readResource(rm *resourceMetrics) *scrape {
	target, _ := lookup(rm.Resource.Attributes, instanceAttr)

	sc := &scrape{target: target, build: vulncore.NewSnapshotBuilder()}

	for i := range rm.ScopeMetrics {
		metrics := rm.ScopeMetrics[i].Metrics
		for j := range metrics {
			sc.readMetric(&metrics[j])
		}
	}

	return sc
}

func (sc *scrape) readMetric(m *metric) {
	pts := m.samples()
	for i := range pts {
		sc.readPoint(m.Name, &pts[i])
	}
}

func (sc *scrape) readPoint(name string, p *dataPoint) {
	v := p.value()
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}

	if p.TimeUnixNano > 0 {
		if at := time.Unix(0, int64(p.TimeUnixNano)); at.After(sc.at) {
			sc.at = at
		}
	}

	if name == upMetric {
		ok := v == 1
		sc.up = &ok

		return
	}

	sc.build.Sample(name, otlpLabels{point: p.Attributes}, v)
}
