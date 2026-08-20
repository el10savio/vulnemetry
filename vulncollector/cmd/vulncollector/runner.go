package main

import (
	"context"
	"log/slog"

	"golang.org/x/sync/errgroup"

	"github.com/el10savio/vulnemetry/vulncollector/lib"
	"github.com/el10savio/vulnemetry/vulncollector/srv"
)

type runner struct {
	cfg    Config
	log    *slog.Logger
	col    *lib.Collector
	server *srv.Server
}

func newRunner(cfg *Config) (*runner, error) {
	if err := cfg.loadEnv(); err != nil {
		return nil, err
	}

	log, err := cfg.logger()
	if err != nil {
		return nil, err
	}

	return &runner{cfg: *cfg, log: log}, nil
}

func (r *runner) start(ctx context.Context) error {
	libCfg, err := r.cfg.collectorConfig(r.log)
	if err != nil {
		return err
	}

	col, err := lib.New(ctx, libCfg)
	if err != nil {
		return err
	}
	r.col = col

	r.server = srv.New(srv.Deps{
		Registry:  r.col.Registry,
		Index:     r.col.Index,
		Snapshots: r.col.Ingest,
	}, r.log)

	r.log.Info("vulnemetry collector started", "addr", r.cfg.HTTPAddr)

	return nil
}

func (r *runner) runUntilSignal(ctx context.Context) error {
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return r.col.Run(gctx) })
	g.Go(func() error { return r.server.Run(gctx, r.cfg.HTTPAddr) })

	runErr := g.Wait()
	r.log.Info("vulnemetry collector stopped")

	if runErr != nil && ctx.Err() == nil {
		return runErr
	}

	return nil
}
