package sample

import (
	"errors"
	"runtime"
)

type RawFrame struct {
	Function string
	File     string
}

type FrameWeight struct {
	Weight int64
}

func GoroutineWeights(buf []runtime.StackRecord) (map[RawFrame]FrameWeight, []runtime.StackRecord, error) {
	records, buf, err := goroutineProfile(buf)
	if err != nil {
		return nil, buf, err
	}

	weights := make(map[RawFrame]FrameWeight)
	seen := make(map[RawFrame]struct{})
	for i := range records {
		clear(seen)
		frames := runtime.CallersFrames(records[i].Stack())
		for {
			f, more := frames.Next()
			if f.Function != "" && f.File != "" {
				rf := RawFrame{Function: f.Function, File: f.File}
				if _, dup := seen[rf]; !dup {
					seen[rf] = struct{}{}
					w := weights[rf]
					w.Weight++
					weights[rf] = w
				}
			}
			if !more {
				break
			}
		}
	}
	return weights, buf, nil
}

func goroutineProfile(buf []runtime.StackRecord) ([]runtime.StackRecord, []runtime.StackRecord, error) {
	for attempt := 0; attempt < 8; attempt++ {
		n, ok := runtime.GoroutineProfile(buf)
		if ok {
			return buf[:n], buf, nil
		}
		grow := n + n/4 + 16
		if grow <= len(buf) {
			grow = len(buf) + 16
		}
		buf = make([]runtime.StackRecord, grow)
	}
	return nil, buf, errors.New("goroutine profile: goroutine count kept outpacing the buffer")
}
