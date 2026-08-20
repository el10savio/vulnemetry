package main

// The one service expected to produce nothing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/el10savio/vulnemetry/vulnprofiler"
)

const maxDocument = 1 << 20

func main() {
	addr := env("HTTP_ADDR", ":8080")

	window, err := envDuration("PROFILE_WINDOW", 10*time.Second)
	if err != nil {
		log.Fatalf("reporting: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	service := env("SERVICE_NAME", "reporting")

	profiler, err := vulnprofiler.New(vulnprofiler.Config{
		Service: service,
		Window:  window,
	})
	if err != nil {
		log.Fatalf("reporting: vulnprofiler: %v", err)
	}

	go func() {
		if err := profiler.Run(ctx); err != nil && ctx.Err() == nil {
			log.Printf("reporting: vulnemetry stopped: %v", err)
		}
	}()

	var reporter Reporter

	mux := http.NewServeMux()
	mux.Handle("GET /vulnexec", profiler.Handler())

	mux.HandleFunc("POST /report", func(w http.ResponseWriter, r *http.Request) {
		doc, err := io.ReadAll(io.LimitReader(r.Body, maxDocument))
		if err != nil {
			http.Error(w, "read telemetry: "+err.Error(), http.StatusBadRequest)
			return
		}
		if len(doc) == 0 {
			http.Error(w, "empty telemetry document", http.StatusBadRequest)
			return
		}

		summary := reporter.Build(string(doc))
		log.Printf("report region=%s instances=%d healthy=%d p95=%.1fms orders=%d",
			summary.Region, summary.Instances, summary.Healthy, summary.P95Latency, summary.TotalOrders)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(summary)
	})

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("service=%s role=analytics listen=%s window=%s counters=%s/vulnexec",
		service, addr, window, addr)

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("reporting: listen on %s: %v", addr, err)
		}
	}()

	<-ctx.Done()
	log.Printf("service=%s signal received, draining", service)

	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		log.Printf("reporting: shutdown: %v", err)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}
