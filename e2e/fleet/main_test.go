package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestDrained(t *testing.T) {
	type args struct {
		elapsed   time.Duration
		stableFor time.Duration
		runFor    time.Duration
		settle    time.Duration
	}
	type want struct {
		drained bool
	}

	const (
		runFor = 2 * time.Minute
		settle = 20 * time.Second
	)

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the run finished and the table stopped moving",
			args: args{elapsed: 3 * time.Minute, stableFor: 30 * time.Second, runFor: runFor, settle: settle},
			want: want{drained: true},
		},
		{
			name: "settled but the run has not finished",
			args: args{elapsed: 30 * time.Second, stableFor: time.Minute, runFor: runFor, settle: settle},
			want: want{drained: false},
		},
		{
			name: "the run finished but rows are still arriving",
			args: args{elapsed: 3 * time.Minute, stableFor: 2 * time.Second, runFor: runFor, settle: settle},
			want: want{drained: false},
		},
		{
			name: "neither condition met",
			args: args{elapsed: 10 * time.Second, stableFor: time.Second, runFor: runFor, settle: settle},
			want: want{drained: false},
		},
		{
			name: "exactly at both boundaries counts as drained",
			args: args{elapsed: runFor, stableFor: settle, runFor: runFor, settle: settle},
			want: want{drained: true},
		},
		{
			name: "one instant short of the settle window",
			args: args{elapsed: runFor, stableFor: settle - time.Nanosecond, runFor: runFor, settle: settle},
			want: want{drained: false},
		},
		{
			name: "one instant short of the run duration",
			args: args{elapsed: runFor - time.Nanosecond, stableFor: settle, runFor: runFor, settle: settle},
			want: want{drained: false},
		},
		{
			name: "zero thresholds at zero elapsed",
			args: args{elapsed: 0, stableFor: 0, runFor: 0, settle: 0},
			want: want{drained: true},
		},
		{
			name: "zero thresholds after an hour",
			args: args{elapsed: time.Hour, stableFor: time.Hour, runFor: 0, settle: 0},
			want: want{drained: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, want{
				drained: drained(tt.args.elapsed, tt.args.stableFor, tt.args.runFor, tt.args.settle),
			})
		})
	}
}

type countingRowReader struct {
	mu     sync.Mutex
	counts []uint64
	calls  int
	rows   []hit
	err    error
}

func (r *countingRowReader) Count(context.Context) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return 0, r.err
	}
	i := r.calls
	r.calls++
	if i >= len(r.counts) {
		i = len(r.counts) - 1
	}
	return r.counts[i], nil
}

func (r *countingRowReader) Rows(context.Context) ([]hit, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.rows, nil
}

func TestWaitForDrain(t *testing.T) {
	type args struct {
		counts    []uint64
		readerErr error
		runFor    time.Duration
		settle    time.Duration
	}
	type want struct {
		rows        uint64
		errContains string
		errored     bool
	}

	original := drainPoll
	drainPoll = time.Millisecond
	t.Cleanup(func() { drainPoll = original })

	forever := make([]uint64, 10000)
	for i := range forever {
		forever[i] = uint64(i + 1)
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a table that grows and then settles",
			args: args{
				counts: []uint64{0, 5, 20, 50, 50},
				runFor: time.Millisecond, settle: 5 * time.Millisecond,
			},
			want: want{rows: 50},
		},
		{
			name: "a run that produced nothing still settles",
			args: args{
				counts: []uint64{0},
				runFor: time.Millisecond, settle: 5 * time.Millisecond,
			},
			want: want{rows: 0},
		},
		{
			name: "a table that never settles times out with a useful message",
			args: args{counts: forever, runFor: time.Millisecond, settle: time.Hour},
			want: want{errContains: "never settled", errored: true},
		},
		{
			name: "an unreadable table is an error",
			args: args{
				counts: []uint64{0}, readerErr: errors.New("prometheus: connection refused"),
				runFor: time.Millisecond, settle: time.Millisecond,
			},
			want: want{errContains: "connection refused", errored: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			reader := &countingRowReader{counts: tt.args.counts, err: tt.args.readerErr}

			rows, err := waitForDrain(ctx, reader, time.Now().Add(-time.Second),
				tt.args.runFor, tt.args.settle)

			got := want{errored: err != nil}
			if err != nil {
				if strings.Contains(err.Error(), tt.want.errContains) {
					got.errContains = tt.want.errContains
				}
			} else {
				got.rows = rows
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRunReportsTheVerdict(t *testing.T) {
	type args struct {
		manifests []Manifest
		rows      []hit
	}
	type want struct {
		exitCode int
	}

	original := drainPoll
	drainPoll = time.Millisecond
	t.Cleanup(func() { drainPoll = original })

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a passing run exits zero",
			args: args{manifests: []Manifest{checkoutManifest(), cartManifest()}, rows: []hit{textRow(), yamlRow()}},
			want: want{exitCode: 0},
		},
		{
			name: "a dormant advisory reported as executing exits non-zero",
			args: args{manifests: []Manifest{checkoutManifest(), cartManifest()}, rows: []hit{
				textRow(), yamlRow(),
				row("checkout-a1", "GO-2022-0355", "github.com/valyala/fasthttp.Client.DoTimeout"),
			}},
			want: want{exitCode: 1},
		},
		{
			name: "a run that produced nothing exits non-zero",
			args: args{manifests: []Manifest{checkoutManifest(), cartManifest()}, rows: nil},
			want: want{exitCode: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows := &countingRowReader{
				counts: []uint64{uint64(len(tt.args.rows))}, rows: tt.args.rows,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			code, err := run(ctx, rows, tt.args.manifests,
				time.Millisecond, time.Millisecond, healthyActs(), healthyShared())
			if err != nil {
				t.Skipf("run needs the live vulnerability database: %v", err)
			}

			assert.Equal(t, tt.want, want{exitCode: code})
		})
	}
}
