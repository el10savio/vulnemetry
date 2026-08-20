package indexstore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const bareDSN = "postgres://vulnexec@localhost:5432/vulnexec?sslmode=disable"

func TestTheDSNDecidesWhereItSpeaks(t *testing.T) {
	type want struct {
		maxConns int32
		idle     time.Duration
	}

	tests := []struct {
		name string
		dsn  string
		want want
	}{
		{
			name: "a DSN that says nothing about pooling gets this collector's defaults",
			dsn:  bareDSN,
			want: want{maxConns: defaultMaxConns, idle: defaultMaxConnIdle},
		},
		{
			name: "a DSN that sizes the pool keeps its own size",
			dsn:  bareDSN + "&pool_max_conns=32",
			want: want{maxConns: 32, idle: defaultMaxConnIdle},
		},
		{
			name: "and its own idle time",
			dsn:  bareDSN + "&pool_max_conn_idle_time=90s",
			want: want{maxConns: defaultMaxConns, idle: 90 * time.Second},
		},
		{
			name: "keyword DSNs are read the same way",
			dsn:  "host=localhost user=vulnexec pool_max_conns=16",
			want: want{maxConns: 16, idle: defaultMaxConnIdle},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := poolConfig(tt.dsn)

			require.NoError(t, err)
			assert.Equal(t, tt.want.maxConns, cfg.MaxConns)
			assert.Equal(t, tt.want.idle, cfg.MaxConnIdleTime)
		})
	}
}

func TestADSNThatCannotBeParsedIsRefusedWithoutEchoingIt(t *testing.T) {
	_, err := poolConfig("://not-a-dsn")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "connection string")
	assert.NotContains(t, err.Error(), "not-a-dsn")
}
