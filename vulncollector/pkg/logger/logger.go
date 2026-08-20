package logger

import (
	"fmt"
	"log/slog"

	"github.com/prometheus/common/promslog"
)

func New(level, format string) (*slog.Logger, error) {
	lvl := promslog.NewLevel()
	if err := lvl.Set(level); err != nil {
		return nil, fmt.Errorf("LOG_LEVEL: %w", err)
	}

	f := promslog.NewFormat()
	if err := f.Set(format); err != nil {
		return nil, fmt.Errorf("LOG_FORMAT: %w", err)
	}

	return promslog.New(&promslog.Config{Level: lvl, Format: f}), nil
}
