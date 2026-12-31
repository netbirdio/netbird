package certwatch

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/netbirdio/netbird/encryption/certwatch/certwatchtest"
)

func TestRegisterExpiryGauge(t *testing.T) {
	ca := certwatchtest.NewCA(t)
	expiryA, expiryB := notAfter(1), notAfter(2)
	w, dir := newFileWatcher(t, ca.Issue(t, 1, expiryA))

	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	registration, err := w.RegisterExpiryGauge(meter, "tls_certificate_not_after_seconds")
	require.NoError(t, err)

	assert.Equal(t, expiryA.Unix(), collectGauge(t, reader), "the gauge should report the loaded certificate")

	certwatchtest.WriteFiles(t, dir, ca.Issue(t, 2, expiryB))
	w.tryReload()
	assert.Equal(t, expiryB.Unix(), collectGauge(t, reader), "the gauge should follow a reload")

	require.NoError(t, registration.Unregister())
}

func collectGauge(t *testing.T, reader *sdkmetric.ManualReader) int64 {
	t.Helper()

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	require.Len(t, rm.ScopeMetrics, 1)
	require.Len(t, rm.ScopeMetrics[0].Metrics, 1)
	gauge, ok := rm.ScopeMetrics[0].Metrics[0].Data.(metricdata.Gauge[int64])
	require.True(t, ok, "the expiry must be an int64 gauge")
	require.Len(t, gauge.DataPoints, 1)
	return gauge.DataPoints[0].Value
}
