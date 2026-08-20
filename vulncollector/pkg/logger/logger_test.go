package logger_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncollector/pkg/logger"
)

func TestNew(t *testing.T) {
	type args struct {
		level  string
		format string
	}
	type want struct {
		ok      bool
		mention string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the defaults the collector ships with",
			args: args{level: "info", format: "logfmt"},
			want: want{ok: true},
		},
		{name: "debug", args: args{level: "debug", format: "logfmt"}, want: want{ok: true}},
		{name: "warn", args: args{level: "warn", format: "logfmt"}, want: want{ok: true}},
		{name: "error", args: args{level: "error", format: "logfmt"}, want: want{ok: true}},
		{
			name: "json is the other format Prometheus components emit",
			args: args{level: "info", format: "json"},
			want: want{ok: true},
		},
		{
			name: "an unknown level names LOG_LEVEL rather than defaulting",
			args: args{level: "verbose", format: "logfmt"},
			want: want{mention: "LOG_LEVEL"},
		},
		{
			name: "an unknown format names LOG_FORMAT rather than defaulting",
			args: args{level: "info", format: "yaml"},
			want: want{mention: "LOG_FORMAT"},
		},
		{
			name: "an empty level is a mistake, not a request for the default",
			args: args{level: "", format: "logfmt"},
			want: want{mention: "LOG_LEVEL"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log, err := logger.New(tt.args.level, tt.args.format)

			if tt.want.ok {
				require.NoError(t, err)
				assert.NotNil(t, log)

				return
			}

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want.mention)
			assert.Nil(t, log)
		})
	}
}

func TestTheLevelIsActuallyApplied(t *testing.T) {
	quiet, err := logger.New("error", "logfmt")
	require.NoError(t, err)

	loud, err := logger.New("debug", "logfmt")
	require.NoError(t, err)

	assert.False(t, quiet.Handler().Enabled(t.Context(), -4))
	assert.True(t, loud.Handler().Enabled(t.Context(), -4))
}
