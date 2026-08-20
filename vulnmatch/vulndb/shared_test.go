package vulndb

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/el10savio/vulnemetry/vulnmatch/osv"
)

func testRefresher(t *testing.T, store SharedStore, fetcher Fetcher) *Shared {
	t.Helper()
	return &Shared{
		store:      store,
		fetcher:    fetcher,
		interval:   time.Hour,
		log:        testLogger(t),
		retryDelay: time.Millisecond,
	}
}

func testEntries() []*osv.Entry {
	return []*osv.Entry{{
		ID: "GO-2021-0113",
		Affected: []osv.Affected{{
			Package: struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			}{Name: "golang.org/x/text", Ecosystem: "Go"},
		}},
	}}
}

func TestEnsurePopulated(t *testing.T) {
	type args struct {
		timeout time.Duration
	}
	type want struct {
		err string
	}

	tests := []struct {
		name  string
		args  args
		mocks func(store *MockSharedStore, fetcher *MockFetcher)
		want  want
	}{
		{
			name: "an already-populated database returns immediately",
			args: args{timeout: 10 * time.Second},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				store.EXPECT().IsPopulated(gomock.Any()).Return(true, nil)
				fetcher.EXPECT().CheckModified(gomock.Any()).Times(0)
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Times(0)
			},
			want: want{},
		},
		{
			name: "an empty database is populated before anything is matched against it",
			args: args{timeout: 10 * time.Second},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				gomock.InOrder(
					store.EXPECT().IsPopulated(gomock.Any()).Return(false, nil),
					store.EXPECT().IsPopulated(gomock.Any()).Return(true, nil),
				)
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("2024-05-20T00:00:00Z", nil)
				store.EXPECT().UpstreamModified(gomock.Any()).Return("", nil)
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Return(testEntries(), nil)
				fetcher.EXPECT().Severities(gomock.Any()).
					Return(map[string]string{"GO-2021-0113": "HIGH"}, nil)
				store.EXPECT().
					Populate(gomock.Any(), gomock.Len(1), gomock.Any(), "2024-05-20T00:00:00Z").
					Return(1, nil)
			},
			want: want{},
		},
		{
			name: "a failed sync is retried rather than returned",
			args: args{timeout: 10 * time.Second},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				gomock.InOrder(
					store.EXPECT().IsPopulated(gomock.Any()).Return(false, nil),
					store.EXPECT().IsPopulated(gomock.Any()).Return(false, nil),
					store.EXPECT().IsPopulated(gomock.Any()).Return(true, nil),
				)
				gomock.InOrder(
					fetcher.EXPECT().CheckModified(gomock.Any()).
						Return("", errors.New("vuln.go.dev unreachable")),
					fetcher.EXPECT().CheckModified(gomock.Any()).Return("stamp", nil),
				)
				store.EXPECT().UpstreamModified(gomock.Any()).Return("", nil)
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Return(testEntries(), nil)
				fetcher.EXPECT().Severities(gomock.Any()).Return(nil, nil)
				store.EXPECT().Populate(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(1, nil)
			},
			want: want{},
		},
		{
			name: "an unreadable database is a hard failure",
			args: args{timeout: 10 * time.Second},
			mocks: func(store *MockSharedStore, _ *MockFetcher) {
				store.EXPECT().IsPopulated(gomock.Any()).
					Return(false, errors.New("connection refused"))
			},
			want: want{err: "check vulnerability database: connection refused"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			store := NewMockSharedStore(ctrl)
			fetcher := NewMockFetcher(ctrl)
			tt.mocks(store, fetcher)

			ctx, cancel := context.WithTimeout(context.Background(), tt.args.timeout)
			defer cancel()

			var got want
			if err := testRefresher(t, store, fetcher).EnsurePopulated(ctx); err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEnsurePopulatedReturnsOnCancellation(t *testing.T) {
	type args struct {
		retryDelay time.Duration
	}
	type want struct {
		returnedWithin5s bool
		err              string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "cancelling mid-wait returns rather than blocking the shutdown",
			args: args{retryDelay: 50 * time.Millisecond},
			want: want{returnedWithin5s: true, err: "context canceled"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			store := NewMockSharedStore(ctrl)
			fetcher := NewMockFetcher(ctrl)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			store.EXPECT().IsPopulated(gomock.Any()).Return(false, nil).AnyTimes()

			var once sync.Once
			fetcher.EXPECT().CheckModified(gomock.Any()).
				DoAndReturn(func(context.Context) (string, error) {
					once.Do(cancel)

					return "", errors.New("vuln.go.dev unreachable")
				}).AnyTimes()

			r := testRefresher(t, store, fetcher)
			r.retryDelay = tt.args.retryDelay

			done := make(chan error, 1)
			go func() { done <- r.EnsurePopulated(ctx) }()

			var got want
			select {
			case err := <-done:
				got.returnedWithin5s = true
				if err != nil {
					got.err = err.Error()
				}
			case <-time.After(5 * time.Second):
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSync(t *testing.T) {
	type args struct{}
	type want struct {
		err string
	}

	tests := []struct {
		name  string
		args  args
		mocks func(store *MockSharedStore, fetcher *MockFetcher)
		want  want
	}{
		{
			name: "an unchanged upstream skips the download",
			args: args{},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("2024-05-20T00:00:00Z", nil)
				store.EXPECT().UpstreamModified(gomock.Any()).Return("2024-05-20T00:00:00Z", nil)

				fetcher.EXPECT().GoVulnDB(gomock.Any()).Times(0)
				fetcher.EXPECT().Severities(gomock.Any()).Times(0)
				store.EXPECT().Populate(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
			},
			want: want{},
		},
		{
			name: "a changed upstream is downloaded and stored",
			args: args{},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("2024-05-21T00:00:00Z", nil)
				store.EXPECT().UpstreamModified(gomock.Any()).Return("2024-05-20T00:00:00Z", nil)
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Return(testEntries(), nil)
				fetcher.EXPECT().Severities(gomock.Any()).
					Return(map[string]string{"GO-2021-0113": "HIGH"}, nil)
				store.EXPECT().Populate(gomock.Any(), gomock.Len(1),
					map[string]string{"GO-2021-0113": "HIGH"}, "2024-05-21T00:00:00Z").Return(1, nil)
			},
			want: want{},
		},
		{
			name: "an empty stored stamp always downloads",
			args: args{},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("", nil)
				store.EXPECT().UpstreamModified(gomock.Any()).Return("", nil)
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Return(testEntries(), nil)
				fetcher.EXPECT().Severities(gomock.Any()).Return(nil, nil)
				store.EXPECT().Populate(gomock.Any(), gomock.Any(), gomock.Any(), "").Return(1, nil)
			},
			want: want{},
		},
		{
			name: "an unreadable stored stamp still downloads",
			args: args{},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("stamp", nil)
				store.EXPECT().UpstreamModified(gomock.Any()).
					Return("", errors.New("no meta row yet"))
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Return(testEntries(), nil)
				fetcher.EXPECT().Severities(gomock.Any()).Return(nil, nil)
				store.EXPECT().Populate(gomock.Any(), gomock.Any(), gomock.Any(), "stamp").Return(1, nil)
			},
			want: want{},
		},
		{
			name: "a failed severity join still populates",
			args: args{},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("stamp", nil)
				store.EXPECT().UpstreamModified(gomock.Any()).Return("", nil)
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Return(testEntries(), nil)
				fetcher.EXPECT().Severities(gomock.Any()).Return(nil, errors.New("osv.dev unreachable"))
				store.EXPECT().Populate(gomock.Any(), gomock.Len(1), nil, "stamp").Return(1, nil)
			},
			want: want{},
		},
		{
			name: "an unreadable index aborts before downloading",
			args: args{},
			mocks: func(_ *MockSharedStore, fetcher *MockFetcher) {
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("", errors.New("503"))
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Times(0)
			},
			want: want{err: "read database index: 503"},
		},
		{
			name: "a failed download does not touch the stored snapshot",
			args: args{},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("stamp", nil)
				store.EXPECT().UpstreamModified(gomock.Any()).Return("", nil)
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Return(nil, errors.New("archive corrupt"))
				store.EXPECT().Populate(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
			},
			want: want{err: "archive corrupt"},
		},
		{
			name: "a failed write is reported",
			args: args{},
			mocks: func(store *MockSharedStore, fetcher *MockFetcher) {
				fetcher.EXPECT().CheckModified(gomock.Any()).Return("stamp", nil)
				store.EXPECT().UpstreamModified(gomock.Any()).Return("", nil)
				fetcher.EXPECT().GoVulnDB(gomock.Any()).Return(testEntries(), nil)
				fetcher.EXPECT().Severities(gomock.Any()).Return(nil, nil)
				store.EXPECT().Populate(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					Return(0, errors.New("truncate: deadlock detected"))
			},
			want: want{err: "truncate: deadlock detected"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			store := NewMockSharedStore(ctrl)
			fetcher := NewMockFetcher(ctrl)
			tt.mocks(store, fetcher)

			var got want
			if err := testRefresher(t, store, fetcher).sync(context.Background()); err != nil {
				got.err = err.Error()
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRun(t *testing.T) {
	type args struct {
		interval        time.Duration
		ticksBeforeStop int
		syncErr         error
	}
	type want struct {
		reachedTicks bool
		stopped      bool
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "it ticks and stops on cancellation",
			args: args{interval: 5 * time.Millisecond, ticksBeforeStop: 2},
			want: want{reachedTicks: true, stopped: true},
		},
		{
			name: "a failed sync does not stop the loop",
			args: args{
				interval: 5 * time.Millisecond, ticksBeforeStop: 2,
				syncErr: errors.New("vuln.go.dev unreachable"),
			},
			want: want{reachedTicks: true, stopped: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			store := NewMockSharedStore(ctrl)
			fetcher := NewMockFetcher(ctrl)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			attempts := make(chan struct{}, 8)
			fetcher.EXPECT().CheckModified(gomock.Any()).
				DoAndReturn(func(context.Context) (string, error) {
					select {
					case attempts <- struct{}{}:
					default:
					}

					return "", errOrUnreachable(tt.args.syncErr)
				}).AnyTimes()

			fetcher.EXPECT().GoVulnDB(gomock.Any()).Times(0)

			r := testRefresher(t, store, fetcher)
			r.interval = tt.args.interval

			done := make(chan struct{})
			go func() { defer close(done); r.Run(ctx) }()

			got := want{reachedTicks: true}
			for i := 0; i < tt.args.ticksBeforeStop; i++ {
				select {
				case <-attempts:
				case <-time.After(5 * time.Second):
					got.reachedTicks = false
				}
			}

			cancel()
			select {
			case <-done:
				got.stopped = true
			case <-time.After(5 * time.Second):
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func testLogger(t *testing.T) *slog.Logger {
	t.Helper()

	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func errOrUnreachable(err error) error {
	if err != nil {
		return err
	}

	return errors.New("vuln.go.dev unreachable")
}
