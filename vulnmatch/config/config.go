package config

import (
	"context"
	"log/slog"
	"time"

	"github.com/el10savio/vulnemetry/vulnmatch/vulndb"
)

const (
	DefaultRefresh      = time.Hour
	DefaultBootTimeout  = 10 * time.Minute
	DefaultFetchTimeout = 3 * time.Minute
)

type Config struct {
	Shared       SharedStore
	Refresh      time.Duration
	BootTimeout  time.Duration
	FetchTimeout time.Duration
	Upstream     Upstream
	HTTPClient   HTTPDoer
	Logger       *slog.Logger
}

type Resolved struct {
	Shared      SharedStore
	Logger      *slog.Logger
	Refresh     time.Duration
	BootTimeout time.Duration
	Fetcher     vulndb.Fetcher
}

func (c Config) Resolve() Resolved {
	return Resolved{
		Shared:      c.Shared,
		Logger:      c.logger(),
		Refresh:     c.refreshInterval(),
		BootTimeout: c.bootTimeout(),
		Fetcher:     vulndb.New(c.HTTPClient, c.Upstream),
	}
}

func (c Config) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}

	return slog.New(discardHandler{})
}

func (c Config) refreshInterval() time.Duration {
	if c.Refresh == 0 {
		return DefaultRefresh
	}

	return c.Refresh
}

func (c Config) bootTimeout() time.Duration {
	if c.BootTimeout <= 0 {
		return DefaultBootTimeout
	}

	return c.BootTimeout
}

type SharedStore = vulndb.SharedStore

type Upstream = vulndb.Upstream

type HTTPDoer = vulndb.HTTPDoer

type discardHandler struct{}

func (discardHandler) Enabled(context.Context, slog.Level) bool { return false }

func (discardHandler) Handle(context.Context, slog.Record) error { return nil }

func (h discardHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h discardHandler) WithGroup(string) slog.Handler { return h }
