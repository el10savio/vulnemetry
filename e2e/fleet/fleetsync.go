package main

//go:generate go tool mockgen -source=fleetsync.go -destination=mock_fleetsync_test.go -package=main -self_package=github.com/el10savio/vulnemetry/e2e/fleet

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const logSynced = "shared vulnerability database refreshed"

type sharedDB struct {
	Entries  int
	SyncedAt time.Time
}

type sharedDBReader interface {
	Read(ctx context.Context) (sharedDB, error)
}

type syncActivity struct {
	Replicas int
	Synced   int
}

type syncActivityReader interface {
	Read(ctx context.Context) (syncActivity, error)
}

type pgSharedDBReader struct{ store entryStore }

type entryStore interface {
	Entries(ctx context.Context) (int, error)
	SyncedAt(ctx context.Context) (time.Time, error)
}

func (r pgSharedDBReader) Read(ctx context.Context) (sharedDB, error) {
	n, err := r.store.Entries(ctx)
	if err != nil {
		return sharedDB{}, fmt.Errorf("count shared entries: %w", err)
	}
	at, err := r.store.SyncedAt(ctx)
	if err != nil {
		return sharedDB{}, fmt.Errorf("read shared sync time: %w", err)
	}
	return sharedDB{Entries: n, SyncedAt: at}, nil
}

type dockerSyncActivityReader struct{ project string }

func (r dockerSyncActivityReader) Read(ctx context.Context) (syncActivity, error) {
	names, err := r.containers(ctx)
	if err != nil {
		return syncActivity{}, err
	}

	act := syncActivity{Replicas: len(names)}
	for _, n := range names {
		out, err := r.logs(ctx, n)
		if err != nil {
			return syncActivity{}, err
		}
		if strings.Contains(out, logSynced) {
			act.Synced++
		}
	}
	return act, nil
}

func (r dockerSyncActivityReader) containers(ctx context.Context) ([]string, error) {
	out, err := run3(ctx, "docker", "ps", "-a",
		"--filter", "label=com.docker.compose.project="+r.project,
		"--filter", "label=com.docker.compose.service=collector",
		"--format", "{{.Names}}")
	if err != nil {
		return nil, fmt.Errorf("list collector replicas: %w", err)
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			names = append(names, line)
		}
	}

	return names, nil
}

func (r dockerSyncActivityReader) logs(ctx context.Context, container string) (string, error) {
	out, err := run3(ctx, "docker", "logs", container)
	if err != nil {
		return "", fmt.Errorf("read logs from %s: %w", container, err)
	}

	return out, nil
}

func run3(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)

	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w (%s)", name, err, strings.TrimSpace(buf.String()))
	}

	return buf.String(), nil
}

const (
	fleetID   = "8"
	fleetName = "the fleet matches against a populated shared index"
)

func fleetCheck(ctx context.Context, acts syncActivityReader, shared sharedDBReader) checkResult {
	act, err := acts.Read(ctx)
	if err != nil {
		return fail(fleetID, fleetName, fmt.Sprintf("could not read the collector replicas: %v", err))
	}

	db, err := shared.Read(ctx)
	if err != nil {
		return fail(fleetID, fleetName,
			fmt.Sprintf("could not read the shared vulnerability database: %v", err))
	}

	return checkSharedVulnDB(act, db)
}

func checkSharedVulnDB(act syncActivity, db sharedDB) checkResult {
	if act.Replicas == 0 {
		return fail(fleetID, fleetName,
			"no collector containers found — the run did not deploy the fleet this claim is about")
	}

	if db.Entries == 0 {
		return fail(fleetID, fleetName,
			fmt.Sprintf("%d collector(s) ran, but the shared vulnerability database is empty — "+
				"every one of them would report zero findings for the wrong reason", act.Replicas))
	}

	state := fmt.Sprintf("%d collector(s), %d entries shared, synced at %s",
		act.Replicas, db.Entries, db.SyncedAt.UTC().Format(time.RFC3339))

	if act.Synced > 1 {
		return pass(fleetID, fleetName, state,
			fmt.Sprintf("note: %d collectors performed the download; the index is correct but "+
				"the fleet is doing the work more than once", act.Synced))
	}

	return pass(fleetID, fleetName, state,
		fmt.Sprintf("%d of %d collectors performed the download", act.Synced, act.Replicas))
}
