package counters

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

var tableStamp = time.Date(2026, 8, 15, 12, 0, 0, 0, time.UTC)

func ev(symbol, observer string, samples uint32, ts time.Time) vulncore.ExecEvent {
	return vulncore.ExecEvent{
		Timestamp: ts,
		Symbol:    symbol,
		Package:   "golang.org/x/text/language",
		Module:    "golang.org/x/text",
		Version:   "0.3.6",
		Samples:   samples,
		Observer:  observer,
	}
}

func TestFoldCountsWindowsAndAccumulatesWeight(t *testing.T) {
	type want struct {
		frames  int
		windows uint64
		samples uint64
	}

	tb := New()

	tb.Fold([]vulncore.ExecEvent{ev("language.Parse", vulncore.ObserverCPU, 1, tableStamp)})
	tb.Fold([]vulncore.ExecEvent{ev("language.Parse", vulncore.ObserverCPU, 500, tableStamp)})
	tb.Fold([]vulncore.ExecEvent{ev("language.Parse", vulncore.ObserverCPU, 9, tableStamp)})

	frames := tb.Frames()
	require.Len(t, frames, 1)

	assert.Equal(t, want{frames: 1, windows: 3, samples: 510}, want{
		frames:  len(frames),
		windows: frames[0].Windows,
		samples: frames[0].Samples,
	})
}

func TestFoldKeepsTheLatestSighting(t *testing.T) {
	tb := New()

	later := tableStamp.Add(time.Hour)

	tb.Fold([]vulncore.ExecEvent{ev("language.Parse", vulncore.ObserverCPU, 1, later)})
	tb.Fold([]vulncore.ExecEvent{ev("language.Parse", vulncore.ObserverCPU, 1, tableStamp)})

	frames := tb.Frames()
	require.Len(t, frames, 1)
	assert.True(t, frames[0].LastSeen.Equal(later))
}

func TestObserversAreSeparateEntries(t *testing.T) {
	tb := New()
	tb.Fold([]vulncore.ExecEvent{
		ev("language.Parse", vulncore.ObserverCPU, 10, tableStamp),
		ev("language.Parse", vulncore.ObserverGoroutine, 400, tableStamp),
	})

	frames := tb.Frames()
	require.Len(t, frames, 2)

	byObserver := map[string]uint64{}
	for _, f := range frames {
		byObserver[f.Observer] = f.Samples
	}
	assert.Equal(t, map[string]uint64{
		vulncore.ObserverCPU:       10,
		vulncore.ObserverGoroutine: 400,
	}, byObserver)
}

func TestTableIsBoundedByTheSymbolSet(t *testing.T) {
	const symbols = 500

	tb := New()
	window := make([]vulncore.ExecEvent, 0, symbols)
	for i := 0; i < symbols; i++ {
		window = append(window, ev(fmt.Sprintf("pkg.Func%d", i), vulncore.ObserverCPU, 1, tableStamp))
	}

	tb.Fold(window)
	after1 := tb.Len()

	for i := 0; i < 1000; i++ {
		tb.Fold(window)
	}

	assert.Equal(t, symbols, after1)
	assert.Equal(t, symbols, tb.Len())

	frames := tb.Frames()
	require.Len(t, frames, symbols)
	assert.Equal(t, uint64(1001), frames[0].Windows)
}

func TestFramesAreStablyOrdered(t *testing.T) {
	tb := New()
	for i := 0; i < 50; i++ {
		tb.Fold([]vulncore.ExecEvent{ev(fmt.Sprintf("pkg.Func%02d", i), vulncore.ObserverCPU, 1, tableStamp)})
	}

	first := tb.Frames()
	for i := 0; i < 5; i++ {
		assert.Equal(t, first, tb.Frames())
	}
}
