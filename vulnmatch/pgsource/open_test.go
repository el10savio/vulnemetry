package pgsource

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOpenRejectsAnUnusableTarget(t *testing.T) {
	type args struct {
		dsn string
	}
	type want struct {
		store     bool
		errPrefix string
		errored   bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a malformed dsn",
			args: args{dsn: "://not a dsn"},
			want: want{store: false, errPrefix: "parse postgres dsn: ", errored: true},
		},
		{
			name: "an empty dsn",
			args: args{dsn: ""},
			want: want{store: false, errPrefix: "", errored: true},
		},
		{
			name: "an unreachable server",
			args: args{dsn: "postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"},
			want: want{store: false, errPrefix: "", errored: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			store, err := Open(ctx, tt.args.dsn)

			got := want{store: store != nil, errored: err != nil}
			if err != nil && tt.want.errPrefix != "" &&
				strings.HasPrefix(err.Error(), tt.want.errPrefix) {
				got.errPrefix = tt.want.errPrefix
			}

			assert.Equal(t, tt.want, got)
		})
	}
}
