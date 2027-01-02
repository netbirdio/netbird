// Package geolocationtest serves geolocation databases to tests.
package geolocationtest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// Date is the version of the databases that Download serves.
const Date = "20240312"

const locations = `geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,subdivision_1_iso_code,subdivision_1_name,subdivision_2_iso_code,subdivision_2_name,city_name,metro_code,time_zone,is_in_european_union
2694762,en,EU,Europe,SE,Sweden,E,"Östergötland County",,,Linköping,,Europe/Stockholm,1
2643743,en,EU,Europe,GB,"United Kingdom",ENG,England,,,London,,Europe/London,0
`

// Download answers the requests of http.DefaultClient until the test ends. Requests wait for
// Release, and fail while Fail is set.
type Download struct {
	Fail     atomic.Bool
	Requests atomic.Int32

	files    map[string][]byte
	released chan struct{}
}

// NewDownload serves the database at mmdbPath and a short list of cities.
func NewDownload(t *testing.T, mmdbPath string) *Download {
	t.Helper()
	mmdb, err := os.ReadFile(mmdbPath)
	require.NoError(t, err)

	var tarGz bytes.Buffer
	gz := gzip.NewWriter(&tarGz)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "GeoLite2-City.mmdb", Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(mmdb))}))
	_, err = tw.Write(mmdb)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	w, err := zw.Create("GeoLite2-City-Locations-en.csv")
	require.NoError(t, err)
	_, err = io.WriteString(w, locations)
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	d := &Download{released: make(chan struct{}), files: make(map[string][]byte)}
	for name, content := range map[string][]byte{
		"GeoLite2-City_" + Date + ".tar.gz":  tarGz.Bytes(),
		"GeoLite2-City-CSV_" + Date + ".zip": zipped.Bytes(),
	} {
		d.files[name] = content
		d.files[name+".sha256"] = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(content), name)
	}

	transport := http.DefaultTransport
	http.DefaultTransport = d
	t.Cleanup(func() { http.DefaultTransport = transport })
	return d
}

// Release lets the waiting and all later requests through. Call it once.
func (d *Download) Release() {
	close(d.released)
}

// RoundTrip implements http.RoundTripper.
func (d *Download) RoundTrip(req *http.Request) (*http.Response, error) {
	d.Requests.Add(1)
	if d.Fail.Load() {
		return nil, errors.New("no network")
	}
	select {
	case <-d.released:
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}

	product := strings.Split(strings.TrimPrefix(req.URL.Path, "/geolocation-dbs/"), "/")[0]
	name := product + "_" + Date + "." + req.URL.Query().Get("suffix")
	content, ok := d.files[name]
	if !ok {
		return nil, fmt.Errorf("unexpected request for %s", req.URL)
	}
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Disposition": {"attachment; filename=" + name}},
		ContentLength: int64(len(content)),
		Body:          io.NopCloser(bytes.NewReader(content)),
		Request:       req,
	}, nil
}
