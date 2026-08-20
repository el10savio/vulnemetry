package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCheckSharedVulnDB(t *testing.T) {
	type args struct {
		activity syncActivity
		db       sharedDB
	}
	type want struct {
		status         status
		id             string
		detailContains []string
	}

	synced := time.Date(2026, 8, 12, 9, 0, 0, 0, time.UTC)

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "one collector against a populated index",
			args: args{
				activity: syncActivity{Replicas: 1, Synced: 1},
				db:       sharedDB{Entries: 4138, SyncedAt: synced},
			},
			want: want{status: statusPass, id: "8", detailContains: []string{
				"4138 entries shared", "2026-08-12T09:00:00Z"}},
		},
		{
			name: "a collector that found the index already populated did not need to download",
			args: args{
				activity: syncActivity{Replicas: 1, Synced: 0},
				db:       sharedDB{Entries: 4138, SyncedAt: synced},
			},
			want: want{status: statusPass, id: "8"},
		},
		{
			name: "several collectors sharing one index",
			args: args{
				activity: syncActivity{Replicas: 3, Synced: 1},
				db:       sharedDB{Entries: 4138, SyncedAt: synced},
			},
			want: want{status: statusPass, id: "8"},
		},
		{
			name: "more than one writer is named as waste, not failed as breakage",
			args: args{
				activity: syncActivity{Replicas: 2, Synced: 2},
				db:       sharedDB{Entries: 4138, SyncedAt: synced},
			},
			want: want{status: statusPass, id: "8", detailContains: []string{
				"more than once"}},
		},
		{
			name: "an empty shared index is a failure, not an absence of findings",
			args: args{
				activity: syncActivity{Replicas: 1, Synced: 1},
				db:       sharedDB{Entries: 0},
			},
			want: want{status: statusFail, id: "8", detailContains: []string{"for the wrong reason"}},
		},
		{
			name: "no collectors ran",
			args: args{
				activity: syncActivity{},
				db:       sharedDB{Entries: 4138, SyncedAt: synced},
			},
			want: want{status: statusFail, id: "8", detailContains: []string{"did not deploy the fleet"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkSharedVulnDB(tt.args.activity, tt.args.db)

			observed := want{status: got.Status, id: got.ID}
			for _, sub := range tt.want.detailContains {
				if strings.Contains(joined(got.Detail), sub) {
					observed.detailContains = append(observed.detailContains, sub)
				}
			}

			assert.Equal(t, tt.want, observed)
		})
	}
}

func TestFleetCheck(t *testing.T) {
	type args struct{}
	type want struct {
		status         status
		id             string
		detailContains string
	}

	tests := []struct {
		name  string
		args  args
		mocks func() (syncActivityReader, sharedDBReader)
		want  want
	}{
		{
			name:  "a healthy two-replica fleet passes",
			args:  args{},
			mocks: func() (syncActivityReader, sharedDBReader) { return healthyActs(), healthyShared() },
			want:  want{status: statusPass, id: "8"},
		},
		{
			name: "replicas unreadable",
			args: args{},
			mocks: func() (syncActivityReader, sharedDBReader) {
				return stubActs{err: errors.New("docker daemon not running")},
					stubShared{db: sharedDB{Entries: 1}}
			},
			want: want{
				status: statusFail, id: "8",
				detailContains: "could not read the collector replicas",
			},
		},
		{
			name: "shared database unreadable",
			args: args{},
			mocks: func() (syncActivityReader, sharedDBReader) {
				return stubActs{act: syncActivity{Replicas: 1, Synced: 1}},
					stubShared{err: errors.New("connection refused")}
			},
			want: want{
				status: statusFail, id: "8",
				detailContains: "could not read the shared vulnerability database",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			acts, shared := tt.mocks()
			got := fleetCheck(context.Background(), acts, shared)

			observed := want{status: got.Status, id: got.ID}
			if tt.want.detailContains != "" &&
				strings.Contains(joined(got.Detail), tt.want.detailContains) {
				observed.detailContains = tt.want.detailContains
			}

			assert.Equal(t, tt.want, observed)
		})
	}
}

func healthyActs() syncActivityReader {
	return stubActs{act: syncActivity{Replicas: 1, Synced: 1}}
}

func healthyShared() sharedDBReader {
	return stubShared{db: sharedDB{Entries: 4138, SyncedAt: time.Now().UTC()}}
}

type stubActs struct {
	act syncActivity
	err error
}

func (s stubActs) Read(context.Context) (syncActivity, error) { return s.act, s.err }

type stubShared struct {
	db  sharedDB
	err error
}

func (s stubShared) Read(context.Context) (sharedDB, error) { return s.db, s.err }

func joined(detail []string) string {
	out := ""
	for _, d := range detail {
		out += d + "\n"
	}
	return out
}
