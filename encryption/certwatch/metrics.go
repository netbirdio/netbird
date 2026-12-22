package certwatch

import (
	"context"

	"go.opentelemetry.io/otel/metric"
)

// RegisterExpiryGauge exports the NotAfter time of the served certificate, in
// Unix seconds, as a gauge named name, so an alert can catch a certificate on
// disk that stopped renewing. Unregister the returned registration on shutdown.
func (w *Watcher) RegisterExpiryGauge(meter metric.Meter, name string) (metric.Registration, error) {
	gauge, err := meter.Int64ObservableGauge(name,
		metric.WithDescription("NotAfter time of the served TLS certificate in Unix seconds"),
	)
	if err != nil {
		return nil, err
	}

	return meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		o.ObserveInt64(gauge, w.Leaf().NotAfter.Unix())
		return nil
	}, gauge)
}
