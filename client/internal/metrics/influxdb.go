package metrics

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	maxSampleAge  = 5 * 24 * time.Hour // drop samples older than 5 days
	maxBufferSize = 5 * 1024 * 1024    // drop oldest samples when estimated size exceeds 5 MB
	// estimatedSampleSize is a rough per-sample memory estimate (measurement + tags + fields + timestamp)
	estimatedSampleSize = 256
)

// influxSample is a single InfluxDB line protocol entry.
type influxSample struct {
	measurement string
	tags        string
	fields      map[string]float64
	timestamp   time.Time
}

// influxDBMetrics collects metric events as timestamped samples.
// Each event is recorded with its exact timestamp, pushed once, then cleared.
type influxDBMetrics struct {
	mu      sync.Mutex
	samples []influxSample
	removed uint64
}

func newInfluxDBMetrics() metricsImplementation {
	return &influxDBMetrics{}
}
func (m *influxDBMetrics) RecordConnectionStages(
	_ context.Context,
	agentInfo AgentInfo,
	connectionPairID string,
	connectionType ConnectionType,
	isReconnection bool,
	timestamps ConnectionStageTimestamps,
) {
	signalingReceivedToConnection, connectionToWgHandshake, totalDuration := timestamps.Durations()

	connTypeStr := connectionType.String()
	tags := fmt.Sprintf("deployment_type=%s,connection_type=%s,attempt_type=%s,version=%s,os=%s,arch=%s,peer_id=%s,connection_pair_id=%s",
		agentInfo.DeploymentType.String(),
		connTypeStr,
		attemptType(isReconnection),
		agentInfo.Version,
		agentInfo.OS,
		agentInfo.Arch,
		agentInfo.peerID,
		connectionPairID,
	)

	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	m.samples = append(m.samples, influxSample{
		measurement: "netbird_peer_connection",
		tags:        tags,
		fields: map[string]float64{
			"signaling_to_connection_seconds":    signalingReceivedToConnection,
			"connection_to_wg_handshake_seconds": connectionToWgHandshake,
			"total_seconds":                      totalDuration,
		},
		timestamp: now,
	})
	m.trimLocked()

	log.Tracef("peer connection metrics [%s, %s, %s]: signalingReceived→connection: %.3fs, connection→wg_handshake: %.3fs, total: %.3fs",
		agentInfo.DeploymentType.String(), connTypeStr, attemptType(isReconnection), signalingReceivedToConnection, connectionToWgHandshake, totalDuration)
}

func (m *influxDBMetrics) RecordSyncDuration(_ context.Context, agentInfo AgentInfo, duration time.Duration) {
	tags := fmt.Sprintf("deployment_type=%s,version=%s,os=%s,arch=%s,peer_id=%s",
		agentInfo.DeploymentType.String(),
		agentInfo.Version,
		agentInfo.OS,
		agentInfo.Arch,
		agentInfo.peerID,
	)

	m.mu.Lock()
	defer m.mu.Unlock()

	m.samples = append(m.samples, influxSample{
		measurement: "netbird_sync",
		tags:        tags,
		fields: map[string]float64{
			"duration_seconds": duration.Seconds(),
		},
		timestamp: time.Now(),
	})
	m.trimLocked()
}

func (m *influxDBMetrics) RecordVNCSessionTick(_ context.Context, agentInfo AgentInfo, tick VNCSessionTick) {
	tags := fmt.Sprintf("deployment_type=%s,version=%s,os=%s,arch=%s,peer_id=%s",
		agentInfo.DeploymentType.String(),
		agentInfo.Version,
		agentInfo.OS,
		agentInfo.Arch,
		agentInfo.peerID,
	)

	m.mu.Lock()
	defer m.mu.Unlock()

	fields := map[string]float64{
		"period_seconds":     tick.Period.Seconds(),
		"bytes_out":          float64(tick.BytesOut),
		"writes":             float64(tick.Writes),
		"max_write_bytes":    float64(tick.MaxWriteBytes),
		"write_time_seconds": float64(tick.WriteNanos) / 1e9,
	}
	// Left out rather than written as zero when they were not observed, so a
	// service-mode session does not read as one that sent no updates.
	if tick.FBUsTracked {
		fields["fbus"] = float64(tick.FBUs)
		fields["max_fbu_bytes"] = float64(tick.MaxFBUBytes)
		fields["max_fbu_rects"] = float64(tick.MaxFBURects)
	}

	m.samples = append(m.samples, influxSample{
		measurement: "netbird_vnc_traffic",
		tags:        tags,
		fields:      fields,
		timestamp:   time.Now(),
	})
	m.trimLocked()
}

func (m *influxDBMetrics) RecordSyncPhase(_ context.Context, agentInfo AgentInfo, phase string, duration time.Duration) {
	tags := fmt.Sprintf("deployment_type=%s,version=%s,os=%s,arch=%s,peer_id=%s,phase=%s",
		agentInfo.DeploymentType.String(),
		agentInfo.Version,
		agentInfo.OS,
		agentInfo.Arch,
		agentInfo.peerID,
		phase,
	)

	m.mu.Lock()
	defer m.mu.Unlock()

	m.samples = append(m.samples, influxSample{
		measurement: "netbird_sync_phase",
		tags:        tags,
		fields: map[string]float64{
			"duration_seconds": duration.Seconds(),
		},
		timestamp: time.Now(),
	})
	m.trimLocked()
}

func (m *influxDBMetrics) RecordLoginDuration(_ context.Context, agentInfo AgentInfo, duration time.Duration, success bool) {
	result := "success"
	if !success {
		result = "failure"
	}

	tags := fmt.Sprintf("deployment_type=%s,result=%s,version=%s,os=%s,arch=%s,peer_id=%s",
		agentInfo.DeploymentType.String(),
		result,
		agentInfo.Version,
		agentInfo.OS,
		agentInfo.Arch,
		agentInfo.peerID,
	)

	m.mu.Lock()
	defer m.mu.Unlock()

	m.samples = append(m.samples, influxSample{
		measurement: "netbird_login",
		tags:        tags,
		fields: map[string]float64{
			"duration_seconds": duration.Seconds(),
		},
		timestamp: time.Now(),
	})
	m.trimLocked()

	log.Tracef("login metrics [%s, %s]: duration=%.3fs", agentInfo.DeploymentType.String(), result, duration.Seconds())
}

// Export writes pending samples in InfluxDB line protocol format.
// Format: measurement,tag=val,tag=val field=val,field=val timestamp_ns
func (m *influxDBMetrics) Export(w io.Writer) (exportMark, error) {
	m.mu.Lock()
	samples := make([]influxSample, len(m.samples))
	copy(samples, m.samples)
	mark := exportMark(m.removed + uint64(len(m.samples)))
	m.mu.Unlock()

	for _, s := range samples {
		if _, err := fmt.Fprintf(w, "%s,%s ", s.measurement, s.tags); err != nil {
			return 0, err
		}

		sortedKeys := slices.Sorted(maps.Keys(s.fields))
		first := true
		for _, k := range sortedKeys {
			if !first {
				if _, err := fmt.Fprint(w, ","); err != nil {
					return 0, err
				}
			}
			if _, err := fmt.Fprintf(w, "%s=%g", k, s.fields[k]); err != nil {
				return 0, err
			}
			first = false
		}

		if _, err := fmt.Fprintf(w, " %d\n", s.timestamp.UnixNano()); err != nil {
			return 0, err
		}
	}
	return mark, nil
}

// Discard drops the samples an earlier Export covered and keeps the newer ones
func (m *influxDBMetrics) Discard(mark exportMark) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if uint64(mark) <= m.removed {
		return
	}
	m.dropOldestLocked(int(min(uint64(mark)-m.removed, uint64(len(m.samples)))))
}

// trimLocked removes samples that exceed age or size limits.
// Must be called with m.mu held.
func (m *influxDBMetrics) trimLocked() {
	now := time.Now()

	// drop samples older than maxSampleAge
	cutoff := 0
	for cutoff < len(m.samples) && now.Sub(m.samples[cutoff].timestamp) > maxSampleAge {
		cutoff++
	}
	if cutoff > 0 {
		m.dropOldestLocked(cutoff)
		log.Debugf("influxdb metrics: dropped %d samples older than %s", cutoff, maxSampleAge)
	}

	// drop oldest samples if estimated size exceeds maxBufferSize
	maxSamples := maxBufferSize / estimatedSampleSize
	if len(m.samples) > maxSamples {
		drop := len(m.samples) - maxSamples
		m.dropOldestLocked(drop)
		log.Debugf("influxdb metrics: dropped %d oldest samples to stay under %d MB size limit", drop, maxBufferSize/(1024*1024))
	}
}

func (m *influxDBMetrics) dropOldestLocked(n int) {
	copy(m.samples, m.samples[n:])
	m.samples = m.samples[:len(m.samples)-n]
	m.removed += uint64(n)
}
