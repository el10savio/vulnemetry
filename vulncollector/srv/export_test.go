package srv_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncollector/srv"
	"github.com/el10savio/vulnemetry/vulncore"
)

type exportOf struct {
	instance string
	up       *float64
	at       time.Time
}

func up(v float64) *float64 { return &v }

const exportTemplate = `{"resourceMetrics":[{
  "resource":{"attributes":[
    {"key":"service.name","value":{"stringValue":"vulnexec"}},
    {"key":"service.instance.id","value":{"stringValue":"%[1]s"}},
    {"key":"url.scheme","value":{"stringValue":"http"}}]},
  "scopeMetrics":[{"metrics":[
    %[2]s
    {"name":"scrape_duration_seconds","gauge":{"dataPoints":[
      {"timeUnixNano":"%[3]s","asDouble":0.01}]}},
    {"name":"scrape_samples_scraped","gauge":{"dataPoints":[
      {"timeUnixNano":"%[3]s","asDouble":42}]}},
    {"name":"vulnexec_producer_info","gauge":{"dataPoints":[{"attributes":[
      {"key":"service","value":{"stringValue":"checkout"}},
      {"key":"replica","value":{"stringValue":"pod-a"}},
      {"key":"boot_id","value":{"stringValue":"boot-1"}}],
      "timeUnixNano":"%[3]s","asDouble":1}]}},
    {"name":"vulnexec_frame_windows_total","sum":{
      "aggregationTemporality":2,"isMonotonic":true,
      "dataPoints":[{"attributes":[
        {"key":"symbol","value":{"stringValue":"language.Parse"}},
        {"key":"module","value":{"stringValue":"golang.org/x/text"}},
        {"key":"version","value":{"stringValue":"v0.3.6"}},
        {"key":"observer","value":{"stringValue":"cpu"}}],
        "timeUnixNano":"%[3]s","asDouble":%[4]v}]}}
  ]}]}]}`

func producerExport(t *testing.T, of exportOf, windows float64) []byte {
	t.Helper()

	stamp := "0"
	if !of.at.IsZero() {
		stamp = strconv.FormatInt(of.at.UnixNano(), 10)
	}

	upSeries := ""
	if of.up != nil {
		upSeries = fmt.Sprintf(
			`{"name":"up","gauge":{"dataPoints":[{"timeUnixNano":%q,"asDouble":%v}]}},`,
			stamp, *of.up)
	}

	return []byte(fmt.Sprintf(exportTemplate, of.instance, upSeries, stamp, windows))
}

type captureSink struct {
	mu      sync.Mutex
	calls   int
	target  string
	scraped time.Time
	up      *bool
	snap    vulncore.Snapshot
}

func (c *captureSink) Accept(
	_ context.Context, target string, scraped time.Time, up *bool, snap vulncore.Snapshot,
) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.calls++
	c.target, c.scraped, c.up, c.snap = target, scraped, up, snap
}

func testIngest(t *testing.T) (*srv.Server, *captureSink) {
	t.Helper()

	sink := &captureSink{}

	return srv.New(srv.Deps{Snapshots: sink}, nil), sink
}

func postExport(t *testing.T, s *srv.Server, body []byte) *httptest.ResponseRecorder {
	t.Helper()

	return postRaw(t, s, body, "application/json", "")
}

func postRaw(
	t *testing.T, s *srv.Server, body []byte, contentType, encoding string,
) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/v1/metrics", bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	return rec
}

func gzipped(t *testing.T, body []byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write(body)
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	return buf.Bytes()
}
