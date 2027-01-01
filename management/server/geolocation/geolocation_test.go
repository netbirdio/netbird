package geolocation

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/util"
)

// from https://github.com/maxmind/MaxMind-DB/blob/main/test-data/GeoLite2-City-Test.mmdb
var mmdbPath = "../testdata/GeoLite2-City_20240305.mmdb"

func TestGeoLite_Lookup(t *testing.T) {
	tempDir := t.TempDir()
	filename := path.Join(tempDir, filepath.Base(mmdbPath))
	err := util.CopyFileContents(mmdbPath, filename)
	assert.NoError(t, err)

	db, err := openDB(filename)
	assert.NoError(t, err)

	geo := &geolocationImpl{
		mux:    sync.RWMutex{},
		db:     db,
		stopCh: make(chan struct{}),
	}
	assert.NotNil(t, geo)
	defer func() {
		err = geo.Stop()
		if err != nil {
			t.Errorf("geo.Stop: %s", err)
		}
	}()

	record, err := geo.Lookup(net.ParseIP("89.160.20.128"))
	assert.NoError(t, err)
	assert.NotNil(t, record)
	assert.Equal(t, "SE", record.Country.ISOCode)
	assert.Equal(t, uint(2661886), record.Country.GeonameID)
	assert.Equal(t, "Linköping", record.City.Names.En)
	assert.Equal(t, uint(2694762), record.City.GeonameID)
	assert.Equal(t, "EU", record.Continent.Code)
	assert.Equal(t, uint(6255148), record.Continent.GeonameID)
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network")
}

func TestNewGeolocation_WithoutDownload(t *testing.T) {
	both := []string{mmdbPath, "../testdata/geonames_20240305.db"}

	for name, tc := range map[string]struct {
		open       func(ctx context.Context, dataDir string, autoUpdate bool) (Geolocation, error)
		files      []string
		autoUpdate bool
		opens      bool
	}{
		"fallback, both databases, update on":  {open: NewGeolocationWithFallback, files: both, autoUpdate: true, opens: true},
		"fallback, both databases, update off": {open: NewGeolocationWithFallback, files: both, opens: true},
		"fallback, one database, update on":    {open: NewGeolocationWithFallback, files: both[:1], autoUpdate: true},
		"fallback, no databases, update on":    {open: NewGeolocationWithFallback, autoUpdate: true},
		"strict, both databases, update on":    {open: NewGeolocation, files: both, autoUpdate: true},
		"strict, both databases, update off":   {open: NewGeolocation, files: both, opens: true},
	} {
		t.Run(name, func(t *testing.T) {
			transport := http.DefaultTransport
			http.DefaultTransport = failingTransport{}
			t.Cleanup(func() { http.DefaultTransport = transport })

			dir := t.TempDir()
			for _, file := range tc.files {
				require.NoError(t, util.CopyFileContents(file, filepath.Join(dir, filepath.Base(file))))
			}

			geo, err := tc.open(context.Background(), dir, tc.autoUpdate)
			if !tc.opens {
				require.Error(t, err)
				assert.Nil(t, geo)
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, geo.Stop()) })

			record, err := geo.Lookup(net.ParseIP("89.160.20.128"))
			require.NoError(t, err)
			assert.Equal(t, "SE", record.Country.ISOCode, "the existing database should answer")
			countries, err := geo.GetAllCountries()
			require.NoError(t, err)
			assert.NotEmpty(t, countries, "the existing database should list countries")
		})
	}
}

func TestWriteDatabase(t *testing.T) {
	dir := t.TempDir()
	older := filepath.Join(dir, "GeoLite2-City_20240305.mmdb")
	newer := filepath.Join(dir, "GeoLite2-City_20240312.mmdb")
	require.NoError(t, os.WriteFile(older, []byte("older"), 0o600))

	err := writeDatabase(newer, func(tmp string) error {
		require.NoError(t, os.WriteFile(tmp, []byte("par"), 0o600))
		assert.Equal(t, []string{older}, getExistingDatabases(filepath.Join(dir, mmdbPattern)), "an unfinished file must not count")
		return errors.New("disk full")
	})
	require.Error(t, err)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "only the older database should be left")

	require.NoError(t, writeDatabase(newer, func(tmp string) error { return os.WriteFile(tmp, []byte("newer"), 0o600) }))
	assert.Equal(t, []string{older, newer}, getExistingDatabases(filepath.Join(dir, mmdbPattern)))
}
