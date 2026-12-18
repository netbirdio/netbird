package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/catalog"
)

const (
	// agreeTolerance is the relative difference under which two sources
	// count as quoting the same rate (rounding noise between per-token and
	// per-million figures).
	agreeTolerance = 0.005
	// largeChange flags a rate move a reviewer should double-check.
	largeChange = 0.25
)

// spec is models.yaml.
type spec struct {
	Providers map[string]providerSpec `yaml:"providers"`
}

type providerSpec struct {
	ModelsDev       string      `yaml:"models_dev"`
	ModelsDevSuffix string      `yaml:"models_dev_suffix"`
	LiteLLMPrefix   string      `yaml:"litellm_prefix"`
	Watch           []string    `yaml:"watch"`
	Models          []modelSpec `yaml:"models"`
}

type modelSpec struct {
	ID          string `yaml:"id"`
	Label       string `yaml:"label"`
	ModelsDevID string `yaml:"models_dev_id"`
	LiteLLMID   string `yaml:"litellm_id"`
	Pin         *pin   `yaml:"pin"`
}

type pin struct {
	InputPer1k         float64 `yaml:"input_per_1k"`
	OutputPer1k        float64 `yaml:"output_per_1k"`
	CachedInputPer1k   float64 `yaml:"cached_input_per_1k"`
	CacheReadPer1k     float64 `yaml:"cache_read_per_1k"`
	CacheCreationPer1k float64 `yaml:"cache_creation_per_1k"`
	ContextWindow      int     `yaml:"context_window"`
}

func parseSpec(data []byte) (spec, error) {
	var s spec
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return spec{}, fmt.Errorf("decode models.yaml: %w", err)
	}
	for id, p := range s.Providers {
		if _, ok := catalog.Lookup(id); !ok {
			return spec{}, fmt.Errorf("models.yaml: unknown provider %q", id)
		}
		for _, m := range p.Models {
			if m.ID == "" || m.Label == "" {
				return spec{}, fmt.Errorf("models.yaml: %s: every model needs an id and a label", id)
			}
		}
	}
	return s, nil
}

// quote is one source's price for one model, normalized to USD per 1k.
type quote struct {
	Input, Output, CacheRead, CacheWrite float64
	Context                              int
	// Deprecated is models.dev's status flag; Retires is LiteLLM's
	// deprecation_date, which is often months ahead.
	Deprecated bool
	Retires    string
	Tiered     bool
}

// modelsDev is the subset of models.dev's api.json we read.
type modelsDev map[string]struct {
	Models map[string]struct {
		Cost *struct {
			Input           float64         `json:"input"`
			Output          float64         `json:"output"`
			CacheRead       float64         `json:"cache_read"`
			CacheWrite      float64         `json:"cache_write"`
			ContextOver200k json.RawMessage `json:"context_over_200k"`
			Tiers           json.RawMessage `json:"tiers"`
		} `json:"cost"`
		Limit struct {
			Context int `json:"context"`
		} `json:"limit"`
		Status      string `json:"status"`
		ReleaseDate string `json:"release_date"`
	} `json:"models"`
}

func (md modelsDev) quote(provider, key string) (quote, bool) {
	m, ok := md[provider].Models[key]
	if !ok || m.Cost == nil {
		return quote{}, false
	}
	q := quote{
		Input:      round(m.Cost.Input / 1000),
		Output:     round(m.Cost.Output / 1000),
		CacheRead:  round(m.Cost.CacheRead / 1000),
		CacheWrite: round(m.Cost.CacheWrite / 1000),
		Context:    m.Limit.Context,
		Tiered:     len(m.Cost.ContextOver200k) > 0 || len(m.Cost.Tiers) > 0,
	}
	q.Deprecated = m.Status == "deprecated"
	return q, true
}

// liteLLM is LiteLLM's model_prices_and_context_window.json, decoded
// lazily per key because entries are heterogeneous.
type liteLLM map[string]json.RawMessage

func (ll liteLLM) quote(key string) (quote, bool) {
	raw, ok := ll[key]
	if !ok {
		return quote{}, false
	}
	var m struct {
		Input           *float64 `json:"input_cost_per_token"`
		Output          *float64 `json:"output_cost_per_token"`
		CacheRead       float64  `json:"cache_read_input_token_cost"`
		CacheWrite      float64  `json:"cache_creation_input_token_cost"`
		MaxInputTokens  float64  `json:"max_input_tokens"`
		DeprecationDate string   `json:"deprecation_date"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || m.Input == nil || m.Output == nil {
		return quote{}, false
	}
	q := quote{
		Input:      round(*m.Input * 1000),
		Output:     round(*m.Output * 1000),
		CacheRead:  round(m.CacheRead * 1000),
		CacheWrite: round(m.CacheWrite * 1000),
		Context:    int(m.MaxInputTokens),
	}
	q.Retires = m.DeprecationDate
	return q, true
}

// round drops float noise from unit conversion (0.3/1000 must equal 0.0003).
func round(v float64) float64 {
	r, _ := strconv.ParseFloat(strconv.FormatFloat(v, 'g', 10, 64), 64)
	return r
}

func agree(a, b float64) bool {
	if a == b {
		return true
	}
	return math.Abs(a-b)/math.Max(math.Abs(a), math.Abs(b)) <= agreeTolerance
}

// ratesAgree compares input and output, plus the cache buckets both sources
// quote. A bucket only one source knows is not a disagreement.
func ratesAgree(a, b quote) bool {
	if !agree(a.Input, b.Input) || !agree(a.Output, b.Output) {
		return false
	}
	if a.CacheRead > 0 && b.CacheRead > 0 && !agree(a.CacheRead, b.CacheRead) {
		return false
	}
	return a.CacheWrite == 0 || b.CacheWrite == 0 || agree(a.CacheWrite, b.CacheWrite)
}

// merge prefers models.dev and fills what it lacks from LiteLLM.
func merge(md, ll quote) quote {
	out := md
	if out.CacheRead == 0 {
		out.CacheRead = ll.CacheRead
	}
	if out.CacheWrite == 0 {
		out.CacheWrite = ll.CacheWrite
	}
	if out.Context == 0 {
		out.Context = ll.Context
	}
	out.Retires = ll.Retires
	return out
}

// toModel maps a quote onto the cache fields the provider's pricing
// surfaces read: the OpenAI shape bills cached input from CachedInputPer1k,
// the Anthropic and Bedrock shapes from CacheRead/CacheCreation.
func toModel(m modelSpec, q quote, surfaces []string) catalog.Model {
	out := catalog.Model{
		ID:            m.ID,
		Label:         m.Label,
		InputPer1k:    q.Input,
		OutputPer1k:   q.Output,
		ContextWindow: q.Context,
	}
	if slices.Contains(surfaces, "openai") {
		out.CachedInputPer1k = q.CacheRead
	}
	if slices.Contains(surfaces, "anthropic") || slices.Contains(surfaces, "bedrock") {
		out.CacheReadPer1k = q.CacheRead
		out.CacheCreationPer1k = q.CacheWrite
	}
	return out
}

func fromPin(m modelSpec) catalog.Model {
	return catalog.Model{
		ID:                 m.ID,
		Label:              m.Label,
		InputPer1k:         m.Pin.InputPer1k,
		OutputPer1k:        m.Pin.OutputPer1k,
		CachedInputPer1k:   m.Pin.CachedInputPer1k,
		CacheReadPer1k:     m.Pin.CacheReadPer1k,
		CacheCreationPer1k: m.Pin.CacheCreationPer1k,
		ContextWindow:      m.Pin.ContextWindow,
	}
}

// sources bundles the two upstream documents.
type sources struct {
	md modelsDev
	ll liteLLM
}

func (s sources) lookup(p providerSpec, m modelSpec) (md quote, mdOK bool, ll quote, llOK bool) {
	mdKey := m.ModelsDevID
	if mdKey == "" {
		mdKey = m.ID + p.ModelsDevSuffix
	}
	llKey := m.LiteLLMID
	if llKey == "" {
		llKey = p.LiteLLMPrefix + m.ID
	}
	md, mdOK = s.md.quote(p.ModelsDev, mdKey)
	ll, llOK = s.ll.quote(llKey)
	return md, mdOK, ll, llOK
}

// syncCatalog resolves every model in the spec against the sources and the
// previous models.json. It never invents a price: when the sources cannot
// settle a model it keeps the previous value, and a new model they cannot
// price is an error until someone pins it.
func syncCatalog(sp spec, src sources, prev catalog.ModelsFile, rep *report) (catalog.ModelsFile, error) {
	out := catalog.ModelsFile{Providers: make(map[string][]catalog.Model, len(sp.Providers))}
	for providerID, p := range sp.Providers {
		entry, _ := catalog.Lookup(providerID)
		previous := make(map[string]catalog.Model)
		for _, m := range prev.Providers[providerID] {
			previous[m.ID] = m
		}
		models := make([]catalog.Model, 0, len(p.Models))
		for _, m := range p.Models {
			old, hadOld := previous[m.ID]
			resolved, err := resolveModel(providerID, p, m, src, entry.PricingSurfaces, old, hadOld, rep)
			if err != nil {
				return catalog.ModelsFile{}, err
			}
			if hadOld {
				rep.diff(providerID, old, resolved)
			} else {
				rep.add("added", providerID, m.ID, "new in models.yaml")
			}
			models = append(models, resolved)
		}
		out.Providers[providerID] = models
		rep.newUpstream(providerID, p, src.md)
	}
	return out, nil
}

func resolveModel(providerID string, p providerSpec, m modelSpec, src sources, surfaces []string, old catalog.Model, hadOld bool, rep *report) (catalog.Model, error) {
	md, mdOK, ll, llOK := src.lookup(p, m)
	if q, ok := pickQuote(md, mdOK, ll, llOK); ok {
		rep.retirement(providerID, m.ID, q)
		if q.Tiered {
			rep.add("tiered", providerID, m.ID, "long-context tier pricing upstream; catalog bills the base rate")
		}
	}

	if m.Pin != nil {
		return fromPin(m), nil
	}

	keep := func(reason string) (catalog.Model, error) {
		if !hadOld {
			return catalog.Model{}, fmt.Errorf("%s/%s: %s and there is no current value; add a pin in models.yaml", providerID, m.ID, reason)
		}
		rep.add("kept", providerID, m.ID, reason)
		old.Label = m.Label
		return old, nil
	}

	var q quote
	switch {
	case mdOK && llOK && !ratesAgree(md, ll):
		return keep(fmt.Sprintf("sources disagree: models.dev %s, LiteLLM %s", fmtQuote(md), fmtQuote(ll)))
	case mdOK && llOK:
		q = merge(md, ll)
	case mdOK:
		q = md
		rep.add("single", providerID, m.ID, "models.dev only")
	case llOK:
		q = ll
		rep.add("single", providerID, m.ID, "LiteLLM only")
	default:
		return keep("not found in models.dev or LiteLLM")
	}

	if q.Input == 0 && q.Output == 0 && hadOld && (old.InputPer1k > 0 || old.OutputPer1k > 0) {
		// A source dropping a price to zero would silently stop billing.
		return keep("source reports a zero price for a priced model")
	}
	resolved := toModel(m, q, surfaces)
	if resolved.ContextWindow == 0 && hadOld {
		resolved.ContextWindow = old.ContextWindow
	}
	return resolved, nil
}

func pickQuote(md quote, mdOK bool, ll quote, llOK bool) (quote, bool) {
	switch {
	case mdOK && llOK:
		return merge(md, ll), true
	case mdOK:
		return md, true
	case llOK:
		return ll, true
	}
	return quote{}, false
}

func fmtQuote(q quote) string {
	return fmt.Sprintf("$%s/$%s per 1M", perMillion(q.Input), perMillion(q.Output))
}

func perMillion(per1k float64) string {
	return strconv.FormatFloat(round(per1k*1000), 'f', -1, 64)
}
