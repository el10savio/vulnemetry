package main

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"

	"github.com/el10savio/vulnemetry/vulncollector/lib"
	"github.com/el10savio/vulnemetry/vulncollector/pkg/logger"
)

type Config struct {
	LogLevel      string        `env:"LOG_LEVEL" envDefault:"info"`
	LogFormat     string        `env:"LOG_FORMAT" envDefault:"logfmt"`
	HTTPAddr      string        `env:"HTTP_ADDR" envDefault:":9090"`
	PGDSN         string        `env:"PG_DSN"`
	SeriesTTL     time.Duration `env:"SERIES_TTL"`
	MaxSeries     int           `env:"MAX_SERIES"`
	VulnDBRefresh time.Duration `env:"VULNDB_REFRESH" envDefault:"1h"`
}

func (c *Config) loadEnv() error {
	if err := env.Parse(c); err != nil {
		return fmt.Errorf("parse environment: %w", err)
	}

	return nil
}

func (c Config) logger() (*slog.Logger, error) {
	return logger.New(c.LogLevel, c.LogFormat)
}

func (c Config) collectorConfig(log *slog.Logger) (lib.Config, error) {
	if strings.TrimSpace(c.PGDSN) == "" {
		return lib.Config{}, errors.New("no vulnerability database: set PG_DSN")
	}

	if strings.TrimSpace(c.HTTPAddr) == "" {
		return lib.Config{}, errors.New("no listen address: set HTTP_ADDR")
	}

	return lib.Config{
		PGDSN:         c.PGDSN,
		VulnDBRefresh: c.VulnDBRefresh,
		SeriesTTL:     c.SeriesTTL,
		MaxSeries:     c.MaxSeries,
		Logger:        log,
	}, nil
}
