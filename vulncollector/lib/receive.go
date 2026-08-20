package lib

import (
	"context"
	"errors"
	"time"

	"github.com/el10savio/vulnemetry/vulncore"
	"github.com/el10savio/vulnemetry/vulnmatch"
)

var errUnreachable = errors.New("producer unreachable")

type matcher interface {
	ConsumeSnapshot(ctx context.Context, snap vulncore.Snapshot) ([]vulnmatch.CountedHit, error)
}

type Ingest struct {
	match  matcher
	report *reporter
}

func (i *Ingest) Accept(
	ctx context.Context, target string, scraped time.Time, up *bool, snap vulncore.Snapshot,
) {
	switch {
	case up != nil && !*up:
		i.report.read(readStats{Target: target, Err: errUnreachable})
	case snap.BootID == "":
	case !i.report.export(target, scraped):
	default:
		i.consume(ctx, target, snap)
	}
}

func (i *Ingest) consume(ctx context.Context, target string, snap vulncore.Snapshot) {
	stats := readStats{Target: target, Frames: len(snap.Frames)}

	counted, err := i.match.ConsumeSnapshot(ctx, snap)
	if err != nil {
		stats.Err = err
		i.report.read(stats)

		return
	}

	stats.Hits = len(counted)
	i.report.fleet(snap.Service, snap.Replica, snap.BootID, counted)
	i.report.read(stats)
}
