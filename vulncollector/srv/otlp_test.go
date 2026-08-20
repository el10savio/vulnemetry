package srv_test

import (
	"net/http"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

func decodeOne(t *testing.T, body string) *captureSink {
	t.Helper()

	s, sink := testIngest(t)

	rec := postExport(t, s, []byte(body))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, 1, sink.calls)

	return sink
}

func TestTheLatitudeProto3JSONAllows(t *testing.T) {
	type args struct {
		point string
	}
	type want struct {
		windows uint64
		frames  int
	}

	const frame = `{"key":"symbol","value":{"stringValue":"language.Parse"}},
		{"key":"module","value":{"stringValue":"golang.org/x/text"}},
		{"key":"version","value":{"stringValue":"v0.3.6"}},
		{"key":"observer","value":{"stringValue":"cpu"}}`

	body := func(point string) string {
		return `{"resourceMetrics":[{"resource":{"attributes":[
			{"key":"service.instance.id","value":{"stringValue":"checkout:8080"}}]},
			"scopeMetrics":[{"metrics":[
			{"name":"vulnexec_frame_windows_total","sum":{"dataPoints":[` + point + `]}}]}]}]}`
	}

	tests := []struct {
		name string
		args args
		want want
	}{
		{
			name: "a timestamp carried as a decimal string is read",
			args: args{point: `{"attributes":[` + frame + `],"timeUnixNano":"1787151914101000000","asDouble":4}`},
			want: want{windows: 4, frames: 1},
		},
		{
			name: "a timestamp carried as a bare number is read",
			args: args{point: `{"attributes":[` + frame + `],"timeUnixNano":1787151914101000000,"asDouble":4}`},
			want: want{windows: 4, frames: 1},
		},
		{
			name: "a value carried as asInt is read rather than dropped as zero",
			args: args{point: `{"attributes":[` + frame + `],"timeUnixNano":"1","asInt":"11"}`},
			want: want{windows: 11, frames: 1},
		},
		{
			name: "a NaN value is ignored rather than counted",
			args: args{point: `{"attributes":[` + frame + `],"timeUnixNano":"1","asDouble":"NaN"}`},
			want: want{windows: 0, frames: 0},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := decodeOne(t, body(tt.args.point))

			assert.Equal(t, "checkout:8080", sink.target)

			require.Len(t, sink.snap.Frames, tt.want.frames)
			if tt.want.frames > 0 {
				assert.Equal(t, tt.want.windows, sink.snap.Frames[0].Windows)
			}
		})
	}
}

func TestAnAttributeIsReadWhateverTypeItArrivesAs(t *testing.T) {
	sink := decodeOne(t, `{"resourceMetrics":[{"resource":{"attributes":[
		{"key":"service.instance.id","value":{"stringValue":"checkout:8080"}}]},
		"scopeMetrics":[{"metrics":[
		{"name":"vulnexec_producer_info","gauge":{"dataPoints":[{"attributes":[
		{"key":"service","value":{"stringValue":"checkout"}},
		{"key":"replica","value":{"intValue":"7"}},
		{"key":"boot_id","value":{"stringValue":"boot-1"}},
		{"key":"cpu_profiling","value":{"boolValue":true}}],
		"timeUnixNano":"1","asDouble":1}]}}]}]}]}`)

	assert.Equal(t, "checkout", sink.snap.Service)
	assert.Equal(t, "7", sink.snap.Replica)
	assert.True(t, sink.snap.CPUAvailable)
}

func TestTheProducersServiceIsNotOverwrittenByTheScrapeJobsName(t *testing.T) {
	sink := decodeOne(t, `{"resourceMetrics":[{"resource":{"attributes":[
		{"key":"service.name","value":{"stringValue":"vulnexec"}},
		{"key":"service.instance.id","value":{"stringValue":"checkout:8080"}}]},
		"scopeMetrics":[{"metrics":[
		{"name":"vulnexec_producer_info","gauge":{"dataPoints":[{"attributes":[
		{"key":"service","value":{"stringValue":"checkout"}},
		{"key":"boot_id","value":{"stringValue":"boot-1"}}],
		"timeUnixNano":"1","asDouble":1}]}}]}]}]}`)

	assert.Equal(t, "checkout", sink.snap.Service)
}

func TestAContainerTheDecoderHasNoCaseForIsIgnoredRatherThanFailing(t *testing.T) {
	sink := decodeOne(t, `{"resourceMetrics":[{"resource":{"attributes":[
		{"key":"service.instance.id","value":{"stringValue":"checkout:8080"}}]},
		"scopeMetrics":[{"metrics":[
		{"name":"some_histogram","histogram":{"dataPoints":[{"count":"3"}]}},
		{"name":"vulnexec_window_seconds","gauge":{"dataPoints":[{"timeUnixNano":"1","asDouble":10}]}}]}]}]}`)

	assert.Equal(t, uint32(10000), sink.snap.WindowMs)
}

func TestARealCollectorsExportIsRead(t *testing.T) {
	body, err := os.ReadFile("testdata/export.json")
	require.NoError(t, err)

	sink := decodeOne(t, string(body))

	assert.Equal(t, "host.docker.internal:14318", sink.target)
	require.NotNil(t, sink.up)
	assert.True(t, *sink.up)

	assert.Equal(t, "gate", sink.snap.Service)
	assert.Equal(t, "d675e8139a1f248b", sink.snap.BootID)
	assert.Equal(t, uint32(2000), sink.snap.WindowMs)
	assert.Len(t, sink.snap.Frames, 3)
	assert.False(t, sink.scraped.IsZero())

	for _, f := range sink.snap.Frames {
		assert.NotEmpty(t, f.Symbol)
		assert.NotEmpty(t, f.Module)
		assert.Contains(t, []string{vulncore.ObserverCPU, vulncore.ObserverGoroutine}, f.Observer)
	}
}
