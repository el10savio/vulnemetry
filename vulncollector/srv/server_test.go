package srv_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncollector/srv"
)

type fakeCollector struct {
	ready bool
	reg   *prometheus.Registry
}

func (f *fakeCollector) Ready() bool { return f.ready }

func (f *fakeCollector) Registry() *prometheus.Registry {
	if f.reg == nil {
		f.reg = prometheus.NewRegistry()
		f.reg.MustRegister(prometheus.NewCounter(
			prometheus.CounterOpts{Name: "vulnexec_fake_total", Help: "fake"}))
	}

	return f.reg
}

func newServer(t *testing.T, col *fakeCollector) *srv.Server {
	t.Helper()

	return srv.New(srv.Deps{
		Registry: col.Registry(),
		Index:    col,
	}, slog.New(slog.DiscardHandler))
}

func do(s *srv.Server, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(method, path, nil))

	return rec
}

func TestTheRouteTable(t *testing.T) {
	type args struct {
		ready  bool
		method string
		path   string
	}
	type want struct {
		status int
		body   string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "liveness is ok while the process is serving",
			args: args{ready: true, method: http.MethodGet, path: "/-/healthy"},
			want: want{status: http.StatusOK, body: "ok"},
		},
		{
			name: "liveness is ok even when not ready",
			args: args{ready: false, method: http.MethodGet, path: "/-/healthy"},
			want: want{status: http.StatusOK, body: "ok"},
		},
		{
			name: "readiness reports ready",
			args: args{ready: true, method: http.MethodGet, path: "/-/ready"},
			want: want{status: http.StatusOK, body: "ready"},
		},
		{
			name: "readiness reports not ready",
			args: args{ready: false, method: http.MethodGet, path: "/-/ready"},
			want: want{status: http.StatusServiceUnavailable, body: "not ready"},
		},
		{
			name: "a probe with the wrong method is not found",
			args: args{ready: true, method: http.MethodPost, path: "/-/healthy"},
			want: want{status: http.StatusMethodNotAllowed},
		},
		{
			name: "an unknown path is not found",
			args: args{ready: true, method: http.MethodGet, path: "/debug/state"},
			want: want{status: http.StatusNotFound},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(newServer(t, &fakeCollector{ready: tt.args.ready}), tt.args.method, tt.args.path)

			got := want{status: rec.Code}
			if tt.want.body != "" {
				got.body = rec.Body.String()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestMetricsIsServedFromTheCollectorsOwnRegistry(t *testing.T) {
	s := newServer(t, &fakeCollector{ready: true})

	metrics := do(s, http.MethodGet, "/metrics")
	require.Equal(t, http.StatusOK, metrics.Code)
	assert.Contains(t, metrics.Body.String(), "vulnexec_fake_total")
}

func TestTheLandingPageAdvertisesOnlyRoutesThatExist(t *testing.T) {
	s := newServer(t, &fakeCollector{ready: true})

	rec := do(s, http.MethodGet, "/")
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()

	for _, path := range []string{"/metrics", "/-/healthy", "/-/ready"} {
		require.Contains(t, body, `href="`+path+`"`)
		assert.NotEqual(t, http.StatusNotFound, do(s, http.MethodGet, path).Code)
	}

	for _, link := range strings.Split(body, `href="`)[1:] {
		path := link[:strings.Index(link, `"`)]
		assert.NotEqual(t, http.StatusNotFound, do(s, http.MethodGet, path).Code)
	}
}

func TestReadinessIsEvaluatedPerRequest(t *testing.T) {
	col := &fakeCollector{ready: false}
	s := newServer(t, col)

	assert.Equal(t, http.StatusServiceUnavailable, do(s, http.MethodGet, "/-/ready").Code)

	col.ready = true

	assert.Equal(t, http.StatusOK, do(s, http.MethodGet, "/-/ready").Code)
}

func TestANilLoggerIsToleratedRatherThanRequired(t *testing.T) {
	col := &fakeCollector{ready: true}
	s := srv.New(srv.Deps{Registry: col.Registry(), Index: col}, nil)

	require.NotNil(t, s)
	assert.Equal(t, http.StatusOK, do(s, http.MethodGet, "/-/healthy").Code)
}

func TestARouteIsServedOnlyWhenItsDependencyWasSupplied(t *testing.T) {
	col := &fakeCollector{ready: true}

	metricsOnly := srv.New(srv.Deps{Registry: col.Registry()}, nil)

	assert.Equal(t, http.StatusOK, do(metricsOnly, http.MethodGet, "/metrics").Code)
	assert.Equal(t, http.StatusOK, do(metricsOnly, http.MethodGet, "/-/ready").Code)

	indexOnly := srv.New(srv.Deps{Index: col}, nil)

	assert.Equal(t, http.StatusNotFound, do(indexOnly, http.MethodGet, "/metrics").Code)
	assert.NotContains(t, do(indexOnly, http.MethodGet, "/").Body.String(),
		`href="/metrics"`)
}
