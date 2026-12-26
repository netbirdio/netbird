package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type latestVersionServer struct {
	*httptest.Server
	version atomic.Pointer[string]
	hits    atomic.Int32
}

func newLatestVersionServer(t *testing.T) *latestVersionServer {
	t.Helper()

	s := &latestVersionServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		version := s.version.Load()
		if version == nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(*version))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *latestVersionServer) release(version string) {
	s.version.Store(&version)
}

func (s *latestVersionServer) fail() {
	s.version.Store(nil)
}

func newTestConfigProvider(t *testing.T, latest *latestVersionServer, settings configSettings) *configProvider {
	t.Helper()

	settings.serverURL = "https://ingest.example.com"
	settings.periodMinutes = defaultPeriodMinutes
	settings.latestVersionURL = latest.URL
	if settings.versionSince == "" {
		settings.versionSince = defaultVersionSince
	}
	if settings.versionUntil == "" {
		settings.versionUntil = defaultVersionUntil
	}

	provider, err := newConfigProvider(settings, latest.Client())
	require.NoError(t, err)
	return provider
}

func servedConfig(t *testing.T, provider *configProvider) remoteConfig {
	t.Helper()

	recorder := httptest.NewRecorder()
	provider.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/config", nil))
	require.Equal(t, http.StatusOK, recorder.Code, "config endpoint should answer")

	var cfg remoteConfig
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &cfg))
	return cfg
}

func TestReleaseVersion_WindowFloor(t *testing.T) {
	tests := []struct {
		name              string
		latest            string
		lastMinorVersions int
		want              string
	}{
		{name: "three minors", latest: "0.85.2", lastMinorVersions: 3, want: "0.83.0"},
		{name: "only the latest minor", latest: "0.85.2", lastMinorVersions: 1, want: "0.85.0"},
		{name: "window larger than the minor count", latest: "0.2.4", lastMinorVersions: 5, want: "0.0.0"},
		{name: "window stays inside the major", latest: "1.0.3", lastMinorVersions: 3, want: "1.0.0"},
		{name: "v prefix and trailing newline", latest: "v0.85.2\n", lastMinorVersions: 2, want: "0.84.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			latest, err := parseReleaseVersion(tt.latest)
			require.NoError(t, err)

			assert.Equal(t, tt.want, latest.windowFloor(tt.lastMinorVersions).String(), "window floor")
		})
	}
}

func TestParseReleaseVersion_Invalid(t *testing.T) {
	for _, raw := range []string{"", "development", "0.85.x", "1.2.3.4", "<html>"} {
		t.Run(raw, func(t *testing.T) {
			_, err := parseReleaseVersion(raw)
			assert.Error(t, err)
		})
	}
}

func TestReleaseVersion_Less(t *testing.T) {
	tests := []struct {
		name  string
		left  string
		right string
		want  bool
	}{
		{name: "older minor", left: "0.82.9", right: "0.83.0", want: true},
		{name: "newer patch", left: "0.83.1", right: "0.83.0", want: false},
		{name: "equal", left: "0.83.0", right: "0.83.0", want: false},
		{name: "prerelease is below its release", left: "0.83.0-rc1", right: "0.83.0", want: true},
		{name: "release is not below its prerelease", left: "0.83.0", right: "0.83.0-rc1", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			left, err := parseReleaseVersion(tt.left)
			require.NoError(t, err)
			right, err := parseReleaseVersion(tt.right)
			require.NoError(t, err)

			assert.Equal(t, tt.want, left.Less(right), "%s < %s", tt.left, tt.right)
		})
	}
}

func TestConfigProvider_WithoutWindowServesStaticRange(t *testing.T) {
	latest := newLatestVersionServer(t)
	latest.release("0.85.2")
	provider := newTestConfigProvider(t, latest, configSettings{versionSince: "0.60.0", versionUntil: "0.90.0"})

	provider.Run(context.Background())

	cfg := servedConfig(t, provider)
	assert.Equal(t, "0.60.0", cfg.VersionSince, "static version-since")
	assert.Equal(t, "0.90.0", cfg.VersionUntil, "static version-until")
	assert.Equal(t, "https://ingest.example.com", cfg.ServerURL, "server url")
	assert.Equal(t, defaultPeriodMinutes, cfg.PeriodMinutes, "period")
	assert.Zero(t, latest.hits.Load(), "latest version must not be fetched without a window")
}

func TestConfigProvider_WindowRaisesVersionSince(t *testing.T) {
	latest := newLatestVersionServer(t)
	latest.release("0.85.2")
	provider := newTestConfigProvider(t, latest, configSettings{versionSince: "0.60.0", lastMinorVersions: 3})

	require.NoError(t, provider.refresh(context.Background()))

	cfg := servedConfig(t, provider)
	assert.Equal(t, "0.83.0", cfg.VersionSince, "version-since should follow the window")
	assert.Equal(t, defaultVersionUntil, cfg.VersionUntil, "version-until must stay static")
}

func TestConfigProvider_StricterStaticVersionSinceWins(t *testing.T) {
	latest := newLatestVersionServer(t)
	latest.release("0.85.2")
	provider := newTestConfigProvider(t, latest, configSettings{versionSince: "0.84.0", lastMinorVersions: 3})

	require.NoError(t, provider.refresh(context.Background()))

	assert.Equal(t, "0.84.0", servedConfig(t, provider).VersionSince, "static floor is above the window")
}

func TestConfigProvider_NewReleaseMovesWindow(t *testing.T) {
	latest := newLatestVersionServer(t)
	latest.release("0.85.2")
	provider := newTestConfigProvider(t, latest, configSettings{lastMinorVersions: 3})

	require.NoError(t, provider.refresh(context.Background()))
	require.Equal(t, "0.83.0", servedConfig(t, provider).VersionSince, "window before the release")

	latest.release("0.86.0")
	require.NoError(t, provider.refresh(context.Background()))

	assert.Equal(t, "0.84.0", servedConfig(t, provider).VersionSince, "window after the release")
}

func TestConfigProvider_ServesStaticRangeUntilFirstFetch(t *testing.T) {
	latest := newLatestVersionServer(t)
	provider := newTestConfigProvider(t, latest, configSettings{versionSince: "0.60.0", lastMinorVersions: 3})

	assert.Error(t, provider.refresh(context.Background()))

	assert.Equal(t, "0.60.0", servedConfig(t, provider).VersionSince, "static version-since before the first fetch")
}

func TestConfigProvider_FailedFetchKeepsLastWindow(t *testing.T) {
	latest := newLatestVersionServer(t)
	latest.release("0.85.2")
	provider := newTestConfigProvider(t, latest, configSettings{versionSince: "0.60.0", lastMinorVersions: 3})
	require.NoError(t, provider.refresh(context.Background()))

	latest.fail()
	assert.Error(t, provider.refresh(context.Background()))
	latest.release("not a version")
	assert.Error(t, provider.refresh(context.Background()))

	assert.Equal(t, "0.83.0", servedConfig(t, provider).VersionSince, "last known window must survive a failed fetch")
}

func TestConfigProvider_NotConfigured(t *testing.T) {
	provider, err := newConfigProvider(configSettings{}, http.DefaultClient)
	require.NoError(t, err)

	recorder := httptest.NewRecorder()
	provider.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/config", nil))

	assert.Equal(t, http.StatusNotFound, recorder.Code, "config endpoint without a server url")
}

func TestLoadConfigSettings(t *testing.T) {
	t.Setenv("CONFIG_METRICS_SERVER_URL", "https://ingest.example.com")
	t.Setenv("CONFIG_VERSION_SINCE", "0.60.0")
	t.Setenv("CONFIG_VERSION_UNTIL", "")
	t.Setenv("CONFIG_PERIOD_MINUTES", "15")
	t.Setenv("CONFIG_LAST_MINOR_VERSIONS", "3")
	t.Setenv("CONFIG_LATEST_VERSION_URL", "")

	settings, err := loadConfigSettings()
	require.NoError(t, err)

	assert.Equal(t, configSettings{
		serverURL:         "https://ingest.example.com",
		versionSince:      "0.60.0",
		versionUntil:      defaultVersionUntil,
		periodMinutes:     15,
		lastMinorVersions: 3,
		latestVersionURL:  defaultLatestVersionURL,
	}, settings, "settings from env")
}

func TestLoadConfigSettings_Invalid(t *testing.T) {
	tests := []struct {
		name              string
		versionSince      string
		lastMinorVersions string
	}{
		{name: "window is not a number", versionSince: "0.60.0", lastMinorVersions: "three"},
		{name: "window is negative", versionSince: "0.60.0", lastMinorVersions: "-1"},
		{name: "window with an unparseable version-since", versionSince: "latest", lastMinorVersions: "3"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CONFIG_VERSION_SINCE", tt.versionSince)
			t.Setenv("CONFIG_LAST_MINOR_VERSIONS", tt.lastMinorVersions)

			_, err := loadConfigSettings()
			assert.Error(t, err)
		})
	}
}
