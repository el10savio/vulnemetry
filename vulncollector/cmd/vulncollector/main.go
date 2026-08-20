package main

import (
	"context"
	"log"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
)

func main() {
	if err := newRoot().Execute(); err != nil {
		log.Fatalf("vulnemetry-collector: %v", err)
	}
}

func newRoot() *cobra.Command {
	cfg := &Config{}

	return &cobra.Command{
		Use:   "vulnemetry-collector",
		Short: "Pull execution counters, cross-reference them, and expose the hits for scrape",
		Args:  cobra.NoArgs,
		RunE:  func(*cobra.Command, []string) error { return runCollector(cfg) },
	}
}

func runCollector(cfg *Config) error {
	r, err := newRunner(cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := r.start(ctx); err != nil {
		return err
	}
	defer r.col.Close() //nolint:errcheck

	return r.runUntilSignal(ctx)
}
