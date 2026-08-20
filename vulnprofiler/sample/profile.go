package sample

// CPU-profile reduction to per-frame weight

import (
	"errors"
	"fmt"
	"io"

	"github.com/google/pprof/profile"
)

func CPUWeights(p *profile.Profile) (map[RawFrame]FrameWeight, error) {
	idx, err := sampleValueIndex(p)
	if err != nil {
		return nil, err
	}

	weights := make(map[RawFrame]FrameWeight)
	seen := make(map[RawFrame]struct{})

	for _, s := range p.Sample {
		if idx >= len(s.Value) {
			continue
		}

		v := s.Value[idx]
		if v == 0 {
			continue
		}

		collectFrames(s, seen)
		for rf := range seen {
			w := weights[rf]
			w.Weight += v
			weights[rf] = w
		}
	}

	return weights, nil
}

func collectFrames(s *profile.Sample, seen map[RawFrame]struct{}) {
	clear(seen)

	for _, loc := range s.Location {
		for _, line := range loc.Line {
			fn := line.Function
			if fn == nil || fn.Name == "" {
				continue
			}

			seen[RawFrame{Function: fn.Name, File: fn.Filename}] = struct{}{}
		}
	}
}

func ParseProfile(r io.Reader) (*profile.Profile, error) {
	p, err := profile.Parse(r)
	if err != nil {
		return nil, fmt.Errorf("parse profile: %w", err)
	}

	return p, nil
}

func sampleValueIndex(p *profile.Profile) (int, error) {
	if len(p.SampleType) == 0 {
		return 0, errors.New("profile has no sample types")
	}
	for i, st := range p.SampleType {
		if st.Type == "samples" && st.Unit == "count" {
			return i, nil
		}
	}

	for _, st := range p.SampleType {
		if st.Type == "goroutine" || st.Type == "goroutines" {
			return 0, errors.New("profile is a goroutine profile, not a CPU profile; " +
				"its weights are wall-clock occupancy, not CPU time (use GoroutineWeights)")
		}
	}

	return 0, nil
}
