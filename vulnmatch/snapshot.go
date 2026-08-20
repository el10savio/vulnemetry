package vulnmatch

import (
	"context"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch/flatten"
)

type CountedHit = flatten.CountedHit

func (c *Consumer) ConsumeSnapshot(ctx context.Context, snap vulncore.Snapshot) ([]CountedHit, error) {
	events, windows := flatten.Events(snap)

	hits, err := c.ConsumeEvents(ctx, events)
	if err != nil {
		return nil, err
	}

	return flatten.Count(hits, windows), nil
}
