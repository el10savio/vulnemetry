package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testDSN = "postgres://vulnexec@localhost:5432/vulnexec"

func TestNoDSNIsFatal(t *testing.T) {
	_, err := Config{HTTPAddr: ":9090"}.collectorConfig(nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "PG_DSN")
}

func TestNoListenAddressIsFatal(t *testing.T) {
	_, err := Config{PGDSN: testDSN}.collectorConfig(nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP_ADDR")
}

func TestTheEnvironmentIsTheWayIn(t *testing.T) {
	t.Setenv("PG_DSN", testDSN)

	var cfg Config
	require.NoError(t, cfg.loadEnv())

	libCfg, err := cfg.collectorConfig(nil)

	require.NoError(t, err)
	assert.Equal(t, testDSN, libCfg.PGDSN)
	assert.Equal(t, ":9090", cfg.HTTPAddr)
}

func TestTheSeriesBudgetIsNotDefaultedTwice(t *testing.T) {
	cfg, err := Config{HTTPAddr: ":9090", PGDSN: testDSN}.collectorConfig(nil)

	require.NoError(t, err)
	assert.Zero(t, cfg.SeriesTTL)
	assert.Zero(t, cfg.MaxSeries)
}
