package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestGeolocationDownloadTimeoutByEnv(t *testing.T) {
	tests := map[string]struct {
		value string
		want  time.Duration
	}{
		"not set":             {value: "", want: defaultGeolocationDownloadTimeout},
		"longer":              {value: "10m", want: 10 * time.Minute},
		"shorter":             {value: "30s", want: 30 * time.Second},
		"number without unit": {value: "300", want: defaultGeolocationDownloadTimeout},
		// A limit of zero or less would end every start before the download begins.
		"zero":     {value: "0s", want: defaultGeolocationDownloadTimeout},
		"negative": {value: "-5m", want: defaultGeolocationDownloadTimeout},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Setenv(envGeolocationDownloadTimeout, tt.value)
			assert.Equal(t, tt.want, geolocationDownloadTimeoutByEnv(), "timeout for %q", tt.value)
		})
	}
}
