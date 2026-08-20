package lib

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestACollectorWithNoVulnerabilityDatabaseIsRefused(t *testing.T) {
	_, _, err := openIndex(t.Context(), Config{})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "PGDSN")
}
