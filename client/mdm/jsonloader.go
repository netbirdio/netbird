package mdm

import (
	"encoding/json"
	"strings"

	log "github.com/sirupsen/logrus"
)

type jsonPolicyFetcher struct {
	fetch func() string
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
	return canonicalizeKeys(decoded)
}

// canonicalizeKeys resolves key names case-insensitively, as the desktop
// loaders do, so a policy written with ADMX-style names ("ManagementURL")
// applies on mobile too. When two spellings of one key are present, the
// canonical spelling wins.
func canonicalizeKeys(decoded map[string]any) map[string]any {
	out := make(map[string]any, len(decoded))
	for name, val := range decoded {
		canonical, known := canonicalKey[strings.ToLower(name)]
		if !known {
			log.Warnf("MDM ignoring unknown managed configuration key: %s", name)
			continue
		}
		if _, exists := out[canonical]; exists && name != canonical {
			continue
		}
		out[canonical] = val
	}
	return out
}
