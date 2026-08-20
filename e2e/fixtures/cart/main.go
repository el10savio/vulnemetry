package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/el10savio/vulnemetry/vulnprofiler"
)

func main() {
	addr := env("HTTP_ADDR", ":8080")

	window, err := envDuration("PROFILE_WINDOW", 10*time.Second)
	if err != nil {
		log.Fatalf("cart: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	service := env("SERVICE_NAME", "cart")

	profiler, err := vulnprofiler.New(vulnprofiler.Config{
		Service: service,
		Window:  window,
	})
	if err != nil {
		log.Fatalf("cart: vulnprofiler: %v", err)
	}

	go func() {
		if err := profiler.Run(ctx); err != nil && ctx.Err() == nil {
			log.Printf("cart: vulnemetry stopped: %v", err)
		}
	}()

	pricer := NewPricer([]byte(pricingRules))

	mux := http.NewServeMux()
	mux.Handle("GET /vulnexec", profiler.Handler())

	mux.HandleFunc("POST /price", func(w http.ResponseWriter, r *http.Request) {
		var cart Cart
		if err := json.NewDecoder(r.Body).Decode(&cart); err != nil {
			http.Error(w, "decode cart: "+err.Error(), http.StatusBadRequest)
			return
		}

		receipt, err := pricer.Price(cart)
		if err != nil {
			http.Error(w, "price cart: "+err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(receipt)
	})

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("service=%s role=pricing listen=%s window=%s counters=%s/vulnexec",
		service, addr, window, addr)

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("cart: listen on %s: %v", addr, err)
		}
	}()

	<-ctx.Done()
	log.Printf("service=%s signal received, draining", service)

	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		log.Printf("cart: shutdown: %v", err)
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
