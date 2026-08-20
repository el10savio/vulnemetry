package srv

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/el10savio/vulnemetry/vulncore"
)

type countingSink struct{ calls int }

func (c *countingSink) Accept(context.Context, string, time.Time, *bool, vulncore.Snapshot) {
	c.calls++
}

func TestABodyPastTheCeilingIsRefusedRatherThanBuffered(t *testing.T) {
	sink := &countingSink{}
	s := New(Deps{Snapshots: sink}, nil)
	s.maxBody = 64

	body := []byte(`{"resourceMetrics":[{"resource":{"attributes":[
		{"key":"service.instance.id","value":{"stringValue":"checkout:8080"}}]},
		"scopeMetrics":[{"metrics":[{"name":"up","gauge":{"dataPoints":[
		{"timeUnixNano":"1","asDouble":1}]}}]}]}]}`)
	require.Greater(t, len(body), 64)

	req := httptest.NewRequest(http.MethodPost, "/v1/metrics", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	assert.Zero(t, sink.calls)
	assert.Less(t, rec.Code, 500)
}
