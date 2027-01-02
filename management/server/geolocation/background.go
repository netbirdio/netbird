package geolocation

import (
	"context"
	"net"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/management/status"
)

// Variables only so that tests can shorten the wait.
var (
	downloadRetryMin = time.Minute
	downloadRetryMax = time.Hour
)

// Background answers from the databases in the data directory, and downloads missing or newer
// ones while the server runs. Without databases every location is unknown.
type Background struct {
	dataDir    string
	autoUpdate bool
	ctx        context.Context
	cancel     context.CancelFunc

	mu      sync.RWMutex
	current Geolocation
	stopped bool
}

// NewBackgroundGeolocation opens the databases in dataDir, if both exist. It makes no requests
// until Start is called.
func NewBackgroundGeolocation(ctx context.Context, dataDir string, autoUpdate bool) *Background {
	ctx, cancel := context.WithCancel(ctx)
	b := &Background{dataDir: dataDir, autoUpdate: autoUpdate, ctx: ctx, cancel: cancel}
	if !hasDatabases(dataDir) {
		return b
	}

	geo, err := NewGeolocation(ctx, dataDir, false)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to open the geolocation databases in %s: %v", dataDir, err)
		return b
	}
	b.current = geo
	return b
}

// Available reports whether the databases are open.
func (b *Background) Available() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.current != nil
}

// Start downloads the databases in the background when they are missing or can be updated, and
// retries until it succeeds. Then it calls loaded, unless the open databases are the newest.
func (b *Background) Start(loaded func(ctx context.Context)) {
	if b.Available() && !b.autoUpdate {
		return
	}
	go b.load(loaded)
}

func (b *Background) load(loaded func(ctx context.Context)) {
	wait := downloadRetryMin
	for {
		geo, err := NewGeolocation(b.ctx, b.dataDir, b.autoUpdate)
		if err == nil {
			if b.use(geo) {
				log.WithContext(b.ctx).Infof("loaded the geolocation databases from %s", b.dataDir)
				loaded(b.ctx)
			}
			return
		}
		if b.ctx.Err() != nil {
			return
		}
		log.WithContext(b.ctx).Warnf("failed to load the geolocation databases, next try in %s: %v", wait, err)

		select {
		case <-b.ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, downloadRetryMax)
	}
}

// use replaces the open databases and returns true. When they come from the same files, or
// after Stop, it closes geo instead.
func (b *Background) use(geo Geolocation) bool {
	b.mu.Lock()
	unused, keep := b.current, b.stopped || sameFiles(b.current, geo)
	if keep {
		unused = geo
	} else {
		b.current = geo
	}
	b.mu.Unlock()

	if unused != nil {
		if err := unused.Stop(); err != nil {
			log.WithContext(b.ctx).Warnf("failed to close geolocation databases: %v", err)
		}
	}
	return !keep
}

func sameFiles(a, b Geolocation) bool {
	first, ok := a.(*geolocationImpl)
	if !ok {
		return false
	}
	second, ok := b.(*geolocationImpl)
	return ok && first.mmdbPath == second.mmdbPath && first.locationDB.filePath == second.locationDB.filePath
}

// Lookup returns an empty record, which means an unknown location, without databases. An error
// would make callers keep a saved location that may be outdated.
func (b *Background) Lookup(ip net.IP) (*Record, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.current == nil {
		return &Record{}, nil
	}
	return b.current.Lookup(ip)
}

// GetAllCountries retrieves a list of all countries.
func (b *Background) GetAllCountries() ([]Country, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.current == nil {
		return nil, errNotLoaded()
	}
	return b.current.GetAllCountries()
}

// GetCitiesByCountry retrieves a list of cities in a specific country based on the country's ISO code.
func (b *Background) GetCitiesByCountry(countryISOCode string) ([]City, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.current == nil {
		return nil, errNotLoaded()
	}
	return b.current.GetCitiesByCountry(countryISOCode)
}

// Stop cancels a running download and closes the databases.
func (b *Background) Stop() error {
	b.cancel()

	b.mu.Lock()
	geo := b.current
	b.current = nil
	b.stopped = true
	b.mu.Unlock()

	if geo == nil {
		return nil
	}
	return geo.Stop()
}

func errNotLoaded() error {
	return status.Errorf(status.PreconditionFailed, "the geolocation databases are not downloaded yet, try again later")
}
