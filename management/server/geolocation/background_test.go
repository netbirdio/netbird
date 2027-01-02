package geolocation

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/geolocation/geolocationtest"
	"github.com/netbirdio/netbird/util"
)

func shortRetries(t *testing.T) {
	t.Helper()
	minWait, maxWait := downloadRetryMin, downloadRetryMax
	downloadRetryMin, downloadRetryMax = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { downloadRetryMin, downloadRetryMax = minWait, maxWait })
}

func lookupCountry(t *testing.T, geo Geolocation) string {
	t.Helper()
	record, err := geo.Lookup(net.ParseIP("89.160.20.128"))
	require.NoError(t, err)
	return record.Country.ISOCode
}

func waitLoaded(t *testing.T, loaded <-chan struct{}) {
	t.Helper()
	select {
	case <-loaded:
	case <-time.After(20 * time.Second):
		t.Fatal("the databases should load")
	}
}

func TestBackground_DownloadsMissingDatabases(t *testing.T) {
	shortRetries(t)
	download := geolocationtest.NewDownload(t, mmdbPath)
	download.Fail.Store(true)

	geo := NewBackgroundGeolocation(context.Background(), t.TempDir(), true)
	t.Cleanup(func() { assert.NoError(t, geo.Stop()) })
	loaded := make(chan struct{})
	geo.Start(func(context.Context) { close(loaded) })

	require.Eventually(t, func() bool { return download.Requests.Load() > 2 }, 10*time.Second, time.Millisecond, "it should retry")
	assert.False(t, geo.Available())
	assert.Empty(t, lookupCountry(t, geo), "a location should be unknown, not an error")
	_, err := geo.GetAllCountries()
	assert.Error(t, err, "an empty list of countries would look like a complete one")

	download.Release()
	download.Fail.Store(false)
	waitLoaded(t, loaded)
	assert.Equal(t, "SE", lookupCountry(t, geo))
	cities, err := geo.GetCitiesByCountry("GB")
	require.NoError(t, err)
	assert.Equal(t, []City{{GeoNameID: 2643743, CityName: "London"}}, cities)
}

func TestBackground_UsesExistingDatabasesMeanwhile(t *testing.T) {
	download := geolocationtest.NewDownload(t, mmdbPath)
	dir := t.TempDir()
	for _, file := range []string{mmdbPath, "../testdata/geonames_20240305.db"} {
		require.NoError(t, util.CopyFileContents(file, filepath.Join(dir, filepath.Base(file))))
	}

	geo := NewBackgroundGeolocation(context.Background(), dir, true)
	t.Cleanup(func() { assert.NoError(t, geo.Stop()) })
	loaded := make(chan struct{})
	geo.Start(func(context.Context) { close(loaded) })
	assert.Equal(t, "SE", lookupCountry(t, geo), "the existing database should answer")
	older, err := geo.GetAllCountries()
	require.NoError(t, err)

	download.Release()
	waitLoaded(t, loaded)
	assert.Equal(t, "SE", lookupCountry(t, geo))
	newer, err := geo.GetAllCountries()
	require.NoError(t, err)
	assert.Len(t, newer, 2, "the downloaded list should replace the existing one")
	assert.NotEqual(t, older, newer)
	assert.Equal(t, []string{filepath.Join(dir, "GeoLite2-City_"+geolocationtest.Date+".mmdb")}, getExistingDatabases(filepath.Join(dir, mmdbPattern)))
}

// Looking all peers up again is expensive, so a restart without newer databases must not do it.
func TestBackground_KeepsNewestDatabases(t *testing.T) {
	geolocationtest.NewDownload(t, mmdbPath).Release()
	dir := t.TempDir()
	downloaded, err := NewGeolocation(context.Background(), dir, true)
	require.NoError(t, err)
	require.NoError(t, downloaded.Stop())

	geo := NewBackgroundGeolocation(context.Background(), dir, true)
	t.Cleanup(func() { assert.NoError(t, geo.Stop()) })
	geo.load(func(context.Context) { t.Error("the databases didn't change") })
	assert.Equal(t, "SE", lookupCountry(t, geo))
}

func TestBackground_StopCancelsDownload(t *testing.T) {
	download := geolocationtest.NewDownload(t, mmdbPath)
	geo := NewBackgroundGeolocation(context.Background(), t.TempDir(), true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		geo.load(func(context.Context) { t.Error("nothing was loaded") })
	}()

	require.Eventually(t, func() bool { return download.Requests.Load() > 0 }, 10*time.Second, time.Millisecond)
	require.NoError(t, geo.Stop())
	require.NoError(t, geo.Stop(), "a second stop should do nothing")
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the download should end with the service")
	}
}

func TestNewGeolocation_NamesTheTimeout(t *testing.T) {
	geolocationtest.NewDownload(t, mmdbPath)
	ctx, cancel := context.WithTimeoutCause(context.Background(), 20*time.Millisecond, errors.New("download took too long"))
	defer cancel()

	_, err := NewGeolocation(ctx, t.TempDir(), true)
	assert.ErrorContains(t, err, "download took too long")
}

func TestLogProgress(t *testing.T) {
	interval := downloadLogInterval
	downloadLogInterval = 5 * time.Millisecond
	t.Cleanup(func() { downloadLogInterval = interval })
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })

	var received atomic.Int64
	received.Store(12_300_000)
	stop := logProgress(context.Background(), "GeoLite2-City.tar.gz", 49_200_000, &received)
	require.Eventually(t, func() bool { return hook.LastEntry() != nil }, 10*time.Second, time.Millisecond)
	stop()
	assert.Equal(t, "downloading GeoLite2-City.tar.gz: 12.3 of 49.2 MB (25%)", hook.LastEntry().Message)
	assert.Equal(t, "12.3 MB", formatProgress(received.Load(), -1), "the size may be unknown")
}
