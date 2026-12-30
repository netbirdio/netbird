package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultVersionSince          = "0.0.0"
	defaultVersionUntil          = "99.99.99"
	defaultPeriodMinutes         = 5
	defaultLatestVersionURL      = "https://pkgs.netbird.io/releases/latest/version"
	latestVersionRefreshInterval = time.Hour
	latestVersionRetryInterval   = time.Minute
	maxLatestVersionBodySize     = 64
)

type releaseVersion struct {
	major      int
	minor      int
	patch      int
	prerelease bool
}

func (v releaseVersion) Less(other releaseVersion) bool {
	if v.major != other.major {
		return v.major < other.major
	}
	if v.minor != other.minor {
		return v.minor < other.minor
	}
	if v.patch != other.patch {
		return v.patch < other.patch
	}
	return v.prerelease && !other.prerelease
}

func (v releaseVersion) String() string {
	return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch)
}

func (v releaseVersion) windowFloor(lastMinorVersions int) releaseVersion {
	minor := v.minor - lastMinorVersions + 1
	if minor < 0 {
		minor = 0
	}
	return releaseVersion{major: v.major, minor: minor}
}

type remoteConfig struct {
	ServerURL     string `json:"server_url"`
	VersionSince  string `json:"version-since"`
	VersionUntil  string `json:"version-until"`
	PeriodMinutes int    `json:"period_minutes"`
}

type configSettings struct {
	serverURL         string
	versionSince      string
	versionUntil      string
	periodMinutes     int
	lastMinorVersions int
	latestVersionURL  string
}

type configProvider struct {
	settings configSettings
	client   *http.Client
	payload  atomic.Pointer[[]byte]
}

func newConfigProvider(settings configSettings, client *http.Client) (*configProvider, error) {
	p := &configProvider{
		settings: settings,
		client:   client,
	}
	if settings.serverURL == "" {
		return p, nil
	}
	if err := p.publish(settings.versionSince); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *configProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	payload := p.payload.Load()
	if payload == nil {
		http.Error(w, "config not configured", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(*payload); err != nil {
		log.Printf("WARN write config response: %v", err)
	}
}

func (p *configProvider) Run(ctx context.Context) {
	if !p.tracksLatestVersion() {
		return
	}

	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		delay := latestVersionRefreshInterval
		if err := p.refresh(ctx); err != nil {
			log.Printf("WARN refresh latest version: %v", err)
			delay = latestVersionRetryInterval
		}
		timer.Reset(delay)
	}
}

func (p *configProvider) tracksLatestVersion() bool {
	return p.settings.serverURL != "" && p.settings.lastMinorVersions > 0
}

func (p *configProvider) refresh(ctx context.Context) error {
	latest, err := p.fetchLatest(ctx)
	if err != nil {
		return fmt.Errorf("fetch latest version: %w", err)
	}

	since, err := p.effectiveSince(latest)
	if err != nil {
		return err
	}

	if err := p.publish(since); err != nil {
		return err
	}
	log.Printf("latest version %s, serving version-since=%s", latest, since)
	return nil
}

func (p *configProvider) fetchLatest(ctx context.Context) (releaseVersion, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.settings.latestVersionURL, nil)
	if err != nil {
		return releaseVersion{}, fmt.Errorf("create request: %w", err)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return releaseVersion{}, fmt.Errorf("send request: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return releaseVersion{}, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLatestVersionBodySize))
	if err != nil {
		return releaseVersion{}, fmt.Errorf("read body: %w", err)
	}

	return parseReleaseVersion(string(body))
}

func (p *configProvider) effectiveSince(latest releaseVersion) (string, error) {
	static, err := parseReleaseVersion(p.settings.versionSince)
	if err != nil {
		return "", fmt.Errorf("parse version-since: %w", err)
	}

	floor := latest.windowFloor(p.settings.lastMinorVersions)
	if static.Less(floor) {
		return floor.String(), nil
	}
	return p.settings.versionSince, nil
}

func (p *configProvider) publish(versionSince string) error {
	data, err := json.Marshal(remoteConfig{
		ServerURL:     p.settings.serverURL,
		VersionSince:  versionSince,
		VersionUntil:  p.settings.versionUntil,
		PeriodMinutes: p.settings.periodMinutes,
	})
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	if isEmptyVersionRange(versionSince, p.settings.versionUntil) {
		log.Printf("WARN version-since %s is not below version-until %s, no client will push",
			versionSince, p.settings.versionUntil)
	}

	p.payload.Store(&data)
	return nil
}

func loadConfigSettings() (configSettings, error) {
	settings := configSettings{
		serverURL:        os.Getenv("CONFIG_METRICS_SERVER_URL"),
		versionSince:     envOr("CONFIG_VERSION_SINCE", defaultVersionSince),
		versionUntil:     envOr("CONFIG_VERSION_UNTIL", defaultVersionUntil),
		periodMinutes:    defaultPeriodMinutes,
		latestVersionURL: envOr("CONFIG_LATEST_VERSION_URL", defaultLatestVersionURL),
	}

	if raw := os.Getenv("CONFIG_PERIOD_MINUTES"); raw != "" {
		period, err := strconv.Atoi(raw)
		if err != nil || period <= 0 {
			log.Printf("WARN invalid CONFIG_PERIOD_MINUTES: %q, using %d", raw, defaultPeriodMinutes)
			period = defaultPeriodMinutes
		}
		settings.periodMinutes = period
	}

	raw := os.Getenv("CONFIG_LAST_MINOR_VERSIONS")
	if raw == "" {
		return settings, nil
	}

	lastMinorVersions, err := strconv.Atoi(raw)
	if err != nil || lastMinorVersions < 0 {
		return configSettings{}, fmt.Errorf("invalid CONFIG_LAST_MINOR_VERSIONS: %q", raw)
	}
	settings.lastMinorVersions = lastMinorVersions

	if lastMinorVersions == 0 {
		return settings, nil
	}
	if _, err := parseReleaseVersion(settings.versionSince); err != nil {
		return configSettings{}, fmt.Errorf("parse CONFIG_VERSION_SINCE: %w", err)
	}
	return settings, nil
}

func parseReleaseVersion(raw string) (releaseVersion, error) {
	core := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	core, _, _ = strings.Cut(core, "+")
	core, _, prerelease := strings.Cut(core, "-")

	segments := strings.Split(core, ".")
	if len(segments) > 3 {
		return releaseVersion{}, fmt.Errorf("invalid version %q", raw)
	}

	var numbers [3]int
	for i, segment := range segments {
		number, err := strconv.Atoi(segment)
		if err != nil || number < 0 {
			return releaseVersion{}, fmt.Errorf("invalid version %q", raw)
		}
		numbers[i] = number
	}

	return releaseVersion{
		major:      numbers[0],
		minor:      numbers[1],
		patch:      numbers[2],
		prerelease: prerelease,
	}, nil
}

func isEmptyVersionRange(versionSince, versionUntil string) bool {
	since, err := parseReleaseVersion(versionSince)
	if err != nil {
		return false
	}
	until, err := parseReleaseVersion(versionUntil)
	if err != nil {
		return false
	}
	return !since.Less(until)
}
