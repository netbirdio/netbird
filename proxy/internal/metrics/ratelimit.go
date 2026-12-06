package metrics

import (
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

func (m *Metrics) initRateLimitMetrics(meter metric.Meter) error {
	var err error
	m.rateLimitDecisions, err = meter.Int64Counter(
		"proxy.ratelimit.decisions.total",
		metric.WithUnit("1"),
		metric.WithDescription("Connections and requests the instance rate limiter refused, or would refuse in observe mode, by layer and reason"),
	)
	if err != nil {
		return err
	}
	m.rateLimitBlocks, err = meter.Int64Counter(
		"proxy.ratelimit.blocks.total",
		metric.WithUnit("1"),
		metric.WithDescription("Sources the instance rate limiter started blocking, by the miss that triggered the block"),
	)
	return err
}

// RecordRateLimitDecision counts a refusal by the instance rate limiter.
// Observed marks a refusal that observe mode let through.
func (m *Metrics) RecordRateLimitDecision(layer, reason string, observed bool) {
	m.rateLimitDecisions.Add(m.ctx, 1, metric.WithAttributes(
		attribute.String("layer", layer),
		attribute.String("reason", reason),
		attribute.String("mode", rateLimitMode(observed)),
	))
}

// RecordRateLimitBlock counts a source starting a block.
func (m *Metrics) RecordRateLimitBlock(cause string, observed bool) {
	m.rateLimitBlocks.Add(m.ctx, 1, metric.WithAttributes(
		attribute.String("cause", cause),
		attribute.String("mode", rateLimitMode(observed)),
	))
}

func rateLimitMode(observed bool) string {
	if observed {
		return "observe"
	}
	return "enforce"
}
