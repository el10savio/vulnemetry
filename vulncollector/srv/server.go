package srv

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Deps struct {
	Registry  *prometheus.Registry
	Index     Index
	Snapshots Snapshots
}

type Index interface {
	Ready() bool
}

type Server struct {
	log    *slog.Logger
	mux    *http.ServeMux
	deps   Deps
	routes []route

	maxBody int64

	// reading is false once a body has been refused and true again once one is read.
	// A misconfigured sender does not send one bad export, it sends one every scrape
	// interval forever, so this is logged on the transition and not on the request.
	reading atomic.Bool
}

type route struct {
	pattern string
	desc    string
	handler http.Handler
}

func New(deps Deps, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	s := &Server{log: log, mux: http.NewServeMux(), deps: deps, maxBody: defaultMaxBody}
	s.reading.Store(true)

	s.routes = s.table()
	for _, rt := range s.routes {
		s.mux.Handle(rt.pattern, rt.handler)
	}

	return s
}

func (s *Server) table() []route {
	rs := []route{
		{"GET /-/healthy", "liveness: is the process serving", http.HandlerFunc(s.healthy)},
		{"GET /-/ready", "readiness: is a vulnerability index installed", http.HandlerFunc(s.ready)},
		{"GET /{$}", "", http.HandlerFunc(s.landing)},
	}

	if s.deps.Registry != nil {
		rs = append(rs, route{
			"GET /metrics",
			"the findings, plus build, go_* and process_* series",
			promhttp.HandlerFor(s.deps.Registry, promhttp.HandlerOpts{}),
		})
	}

	// Described as nothing, so the landing page does not advertise it: a browser
	// cannot POST from a link, and a write path is not something to invite.
	if s.deps.Snapshots != nil {
		rs = append(rs, route{ingestRoute, "", http.HandlerFunc(s.export)})
	}

	return rs
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// Run serves until ctx is done, then drains. A match already under way is worth the
// few seconds: the sender would redeliver it anyway, and half-applying a snapshot
// costs more than waiting for it.
func (s *Server) Run(ctx context.Context, addr string) error {
	s.log.Info("http server starting", "addr", addr)

	srv := &http.Server{Addr: addr, Handler: s.mux, ReadHeaderTimeout: readHeaderTimeout}

	done := make(chan error, 1)
	go func() { done <- serve(srv) }()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}

	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()

	return srv.Shutdown(stop)
}

func serve(srv *http.Server) error {
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}

func (s *Server) healthy(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) ready(w http.ResponseWriter, _ *http.Request) {
	if s.deps.Index != nil && !s.deps.Index.Ready() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready"))

		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready"))
}

func (s *Server) landing(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	b.WriteString(`<!doctype html>
<title>vulnemetry collector</title>
<h1>vulnemetry collector</h1>
<p>Which known-vulnerable functions are executing right now.</p>
<ul>
`)

	for _, rt := range s.routes {
		if rt.desc == "" {
			continue
		}
		path := strings.TrimPrefix(rt.pattern, "GET ")
		fmt.Fprintf(&b, "  <li><a href=%q>%s</a> — %s</li>\n",
			path, html.EscapeString(path), html.EscapeString(rt.desc))
	}

	b.WriteString("</ul>\n")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}
