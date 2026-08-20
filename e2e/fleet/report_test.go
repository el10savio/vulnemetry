package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

func TestReportKeepsObserversApart(t *testing.T) {
	type args struct {
		rows   []hit
		symbol string
	}
	type want struct {
		rowsForSymbol  int
		namesCPU       bool
		namesGoroutine bool
		keepsOwnWeight bool
		showsSummed    bool
	}

	const symbol = "golang.org/x/text/language.Parse"

	observed := func(observer string, samples uint32) hit {
		h := textRow()
		h.Observer, h.Samples = observer, samples
		return h
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the same symbol seen by both observers prints two rows",
			args: args{symbol: symbol, rows: []hit{
				observed(vulncore.ObserverCPU, 10),
				observed(vulncore.ObserverGoroutine, 10),
			}},
			want: want{
				rowsForSymbol: 2, namesCPU: true, namesGoroutine: true,
				keepsOwnWeight: true, showsSummed: false,
			},
		},
		{
			name: "one observer prints one row",
			args: args{symbol: symbol, rows: []hit{observed(vulncore.ObserverCPU, 10)}},
			want: want{
				rowsForSymbol: 1, namesCPU: true, namesGoroutine: false,
				keepsOwnWeight: true, showsSummed: false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := captureStdout(t, func() {
				report([]checkResult{pass("0", "precondition")}, tt.args.rows)
			})

			var rows []string
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, tt.args.symbol) {
					rows = append(rows, line)
				}
			}
			joined := strings.Join(rows, "\n")

			got := want{
				rowsForSymbol:  len(rows),
				namesCPU:       strings.Contains(joined, vulncore.ObserverCPU),
				namesGoroutine: strings.Contains(joined, vulncore.ObserverGoroutine),
				keepsOwnWeight: len(rows) > 0,
			}
			for _, r := range rows {
				if !strings.Contains(r, "10  "+tt.args.symbol) {
					got.keepsOwnWeight = false
				}
				if strings.Contains(r, "20  "+tt.args.symbol) {
					got.showsSummed = true
				}
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestReportStatesThatWeightsAreNotComparable(t *testing.T) {
	type args struct {
		rows []hit
	}
	type want struct {
		saysNotComparable bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "the caveat is printed alongside the table",
			args: args{rows: []hit{textRow()}},
			want: want{saysNotComparable: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := captureStdout(t, func() {
				report([]checkResult{pass("0", "precondition")}, tt.args.rows)
			})

			assert.Equal(t, tt.want, want{
				saysNotComparable: strings.Contains(out, "NOT comparable"),
			})
		})
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	old := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w

	fn()

	require.NoError(t, w.Close())
	os.Stdout = old

	b, err := io.ReadAll(r)
	require.NoError(t, err)
	require.NoError(t, r.Close())
	return string(b)
}
