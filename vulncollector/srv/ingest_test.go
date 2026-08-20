package srv_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWhatOneExportHandsInward(t *testing.T) {
	type args struct {
		up *float64
	}
	type want struct {
		calls   int
		upState string
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a scrape that succeeded hands over a snapshot and up true",
			args: args{up: up(1)},
			want: want{calls: 1, upState: "true"},
		},
		{
			name: "a scrape that failed hands over up false rather than nothing",
			args: args{up: up(0)},
			want: want{calls: 1, upState: "false"},
		},
		{
			name: "a payload with no up at all hands over up absent, which is not up false",
			args: args{up: nil},
			want: want{calls: 1, upState: "absent"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, sink := testIngest(t)

			of := exportOf{instance: "checkout:8080", up: tt.args.up, at: time.Now()}
			rec := postExport(t, s, producerExport(t, of, 3))

			require.Equal(t, http.StatusOK, rec.Code)
			require.Equal(t, tt.want.calls, sink.calls)

			got := "absent"
			if sink.up != nil {
				got = "false"
				if *sink.up {
					got = "true"
				}
			}
			assert.Equal(t, tt.want.upState, got)
		})
	}
}

func TestTheProducerAndItsClockAreTakenFromTheExport(t *testing.T) {
	s, sink := testIngest(t)

	at := time.Now().Truncate(time.Millisecond)
	rec := postExport(t, s, producerExport(t, exportOf{instance: "cart:8080", up: up(1), at: at}, 4))

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "cart:8080", sink.target)
	assert.WithinDuration(t, at, sink.scraped, time.Millisecond)
	require.Len(t, sink.snap.Frames, 1)
	assert.Equal(t, uint64(4), sink.snap.Frames[0].Windows)
}

func TestABodyTheRouteWillNotReadIsRefusedPermanently(t *testing.T) {
	type args struct {
		body        []byte
		contentType string
		encoding    string
	}
	type want struct {
		status int
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a body that is not JSON is a client error, so the sender stops retrying it",
			args: args{body: []byte("{not json"), contentType: "application/json"},
			want: want{status: http.StatusBadRequest},
		},
		{
			name: "a protobuf content type is refused rather than parsed as JSON",
			args: args{body: []byte("{}"), contentType: "application/x-protobuf"},
			want: want{status: http.StatusUnsupportedMediaType},
		},
		{
			name: "a body with no content type at all is refused",
			args: args{body: []byte("{}")},
			want: want{status: http.StatusUnsupportedMediaType},
		},
		{
			name: "a body claiming gzip that is not gzip is refused",
			args: args{body: []byte("{}"), contentType: "application/json", encoding: "gzip"},
			want: want{status: http.StatusBadRequest},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, sink := testIngest(t)

			rec := postRaw(t, s, tt.args.body, tt.args.contentType, tt.args.encoding)

			assert.Equal(t, tt.want.status, rec.Code)
			assert.Zero(t, sink.calls)
			assert.Less(t, rec.Code, 500)
		})
	}
}

func TestAGzippedExportIsRead(t *testing.T) {
	s, sink := testIngest(t)

	of := exportOf{instance: "checkout:8080", up: up(1), at: time.Now()}
	rec := postRaw(t, s, gzipped(t, producerExport(t, of, 3)), "application/json", "gzip")

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 1, sink.calls)
}

func TestAnAcceptedExportAnswersWithAnEmptyJSONObject(t *testing.T) {
	s, _ := testIngest(t)

	of := exportOf{instance: "checkout:8080", up: up(1), at: time.Now()}
	rec := postExport(t, s, producerExport(t, of, 3))

	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, "{}", rec.Body.String())
}

func TestAGetOnTheIngestPathIsNotAllowed(t *testing.T) {
	s, _ := testIngest(t)

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/metrics", nil))

	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
}

func TestEveryResourceInOnePayloadIsHandedOverSeparately(t *testing.T) {
	s, sink := testIngest(t)

	at := time.Now()
	body := twoResources(t,
		producerExport(t, exportOf{instance: "checkout:8080", up: up(1), at: at}, 3),
		producerExport(t, exportOf{instance: "cart:8080", up: up(1), at: at}, 5))

	require.Equal(t, http.StatusOK, postExport(t, s, body).Code)
	assert.Equal(t, 2, sink.calls)
}

func twoResources(t *testing.T, a, b []byte) []byte {
	t.Helper()

	const open = `{"resourceMetrics":[`
	inner := func(body []byte) []byte {
		require.True(t, bytes.HasPrefix(body, []byte(open)))
		require.True(t, bytes.HasSuffix(body, []byte(`]}`)))

		return body[len(open) : len(body)-2]
	}

	return bytes.Join([][]byte{[]byte(open), inner(a), []byte(","), inner(b), []byte(`]}`)}, nil)
}
