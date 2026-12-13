package mdm

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
)

type jsonPolicyFetcher struct {
	fetch func() string

	// Fetch runs on every policy read, so ignored keys are logged only when
	// the payload changes.
	mu      sync.Mutex
	lastRaw string
}

// NewJSONLoader constructs a Loader whose policy source is a JSON-encoded
// object string, as produced by the mobile native layers; a nil fetch
// disables MDM enforcement.
func NewJSONLoader(fetch func() string) *Loader {
	if fetch == nil {
		return NewLoader(nil)
	}
	return NewLoader(&jsonPolicyFetcher{fetch: fetch})
}

func (f *jsonPolicyFetcher) Fetch() map[string]any {
	raw := f.fetch()
	if raw == "" {
		return nil
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		log.Warnf("MDM mobile fetcher: invalid JSON payload from native: %v", err)
		return nil
	}
	out, unknown, shadowed := canonicalizeKeys(decoded)
	f.logIgnored(raw, unknown, shadowed)
	return out
}

func (f *jsonPolicyFetcher) logIgnored(raw string, unknown, shadowed []string) {
	f.mu.Lock()
	changed := raw != f.lastRaw
	f.lastRaw = raw
	f.mu.Unlock()
	if !changed {
		return
	}
	if len(unknown) > 0 {
		log.Warnf("MDM ignoring unknown managed configuration keys: %v", unknown)
	}
	if len(shadowed) > 0 {
		log.Warnf("MDM ignoring duplicate spellings of managed configuration keys: %v", shadowed)
	}
}

// canonicalizeKeys resolves key names case-insensitively so a policy written
// with ADMX-style names ("ManagementURL") applies on mobile too. When one key
// has several spellings, the canonical one wins, then the lowest name in byte
// order, so every load keeps the same value.
func canonicalizeKeys(decoded map[string]any) (out map[string]any, unknown, shadowed []string) {
	names := make([]string, 0, len(decoded))
	for name := range decoded {
		names = append(names, name)
	}
	slices.Sort(names)

	out = make(map[string]any, len(decoded))
	chosen := make(map[string]string, len(decoded))
	for _, name := range names {
		canonical, known := canonicalKey[strings.ToLower(name)]
		if !known {
			unknown = append(unknown, name)
			continue
		}
		if prev, exists := chosen[canonical]; exists {
			if name != canonical {
				shadowed = append(shadowed, name)
				continue
			}
			shadowed = append(shadowed, prev)
		}
		chosen[canonical] = name
		out[canonical] = decoded[name]
	}
	return out, unknown, shadowed
}
