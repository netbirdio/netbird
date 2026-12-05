package main

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/catalog"
	sharedllm "github.com/netbirdio/netbird/shared/llm"
)

const (
	// newModelWindow is how far back a models.dev release date counts as new.
	newModelWindow = 120 * 24 * time.Hour
	// retirementNotice is how far ahead a LiteLLM deprecation date is worth
	// reporting.
	retirementNotice = 60 * 24 * time.Hour
)

// safeID guards the report against upstream ids that would render as
// markdown, links or mentions in the pull request body.
var safeID = regexp.MustCompile(`^[A-Za-z0-9._:@/\[\]-]{1,128}$`)

type item struct {
	provider, model, detail string
}

// report collects what a sync changed or could not settle, grouped by
// section, and renders it as the pull request body.
type report struct {
	now      time.Time
	sections map[string][]item
}

var sectionTitles = []struct{ key, title string }{
	{"changed", "Rate or context changes"},
	{"added", "Added models"},
	{"kept", "Kept the current value (needs a human)"},
	{"deprecated", "Deprecated upstream (consider retiring in models.yaml)"},
	{"single", "Priced from a single source"},
	{"tiered", "Long-context tier pricing not modelled"},
	{"upstream", "New upstream models not in models.yaml"},
}

func newReport(now time.Time) *report {
	return &report{now: now, sections: make(map[string][]item)}
}

func (r *report) add(section, provider, model, detail string) {
	if !safeID.MatchString(model) {
		return
	}
	r.sections[section] = append(r.sections[section], item{provider, model, detail})
}

// diff records each field that moved between the previous and resolved
// model, flagging rate moves above largeChange.
func (r *report) diff(provider string, old, resolved catalog.Model) {
	fields := []struct {
		name     string
		old, new float64
	}{
		{"input", old.InputPer1k, resolved.InputPer1k},
		{"output", old.OutputPer1k, resolved.OutputPer1k},
		{"cached_input", old.CachedInputPer1k, resolved.CachedInputPer1k},
		{"cache_read", old.CacheReadPer1k, resolved.CacheReadPer1k},
		{"cache_creation", old.CacheCreationPer1k, resolved.CacheCreationPer1k},
	}
	var parts []string
	for _, f := range fields {
		if f.old == f.new {
			continue
		}
		part := fmt.Sprintf("%s $%s → $%s per 1M", f.name, perMillion(f.old), perMillion(f.new))
		if f.old == 0 || math.Abs(f.new-f.old)/f.old > largeChange {
			part = "**" + part + "** ⚠️"
		}
		parts = append(parts, part)
	}
	if old.ContextWindow != resolved.ContextWindow {
		parts = append(parts, fmt.Sprintf("context %d → %d", old.ContextWindow, resolved.ContextWindow))
	}
	if len(parts) > 0 {
		r.add("changed", provider, resolved.ID, strings.Join(parts, "; "))
	}
}

// retirement reports a model models.dev marks deprecated, or whose LiteLLM
// deprecation date is past or within retirementNotice.
func (r *report) retirement(provider, model string, q quote) {
	if q.Deprecated {
		r.add("deprecated", provider, model, "models.dev status deprecated")
		return
	}
	date, err := time.Parse("2006-01-02", q.Retires)
	if err != nil || date.Sub(r.now) > retirementNotice {
		return
	}
	verb := "retires"
	if !date.After(r.now) {
		verb = "retired"
	}
	r.add("deprecated", provider, model, fmt.Sprintf("%s %s (LiteLLM)", verb, q.Retires))
}

// watched reports whether a models.dev id belongs to the vendors this
// provider entry cares about. Multi-vendor catalogs (Azure, Bedrock) list
// every vendor's models, so they declare prefixes in models.yaml.
func watched(p providerSpec, id string) bool {
	if len(p.Watch) == 0 {
		return true
	}
	for _, prefix := range p.Watch {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}

// newUpstream lists recent, non-deprecated models.dev models of the
// provider that models.yaml does not offer, compared by the id the proxy
// meters so region and version variants of one model collapse.
func (r *report) newUpstream(providerID string, p providerSpec, md modelsDev) {
	known := make(map[string]struct{}, len(p.Models))
	for _, m := range p.Models {
		known[normalize(providerID, m.ID)] = struct{}{}
		if m.ModelsDevID != "" {
			known[normalize(providerID, m.ModelsDevID)] = struct{}{}
		}
	}
	seen := make(map[string]struct{})
	for key, m := range md[p.ModelsDev].Models {
		id := normalize(providerID, key)
		if _, ok := known[id]; ok || !watched(p, id) {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		released, err := time.Parse("2006-01-02", m.ReleaseDate)
		if err != nil || r.now.Sub(released) > newModelWindow || m.Status == "deprecated" || m.Cost == nil {
			continue
		}
		seen[id] = struct{}{}
		r.add("upstream", providerID, id, "released "+m.ReleaseDate)
	}
}

func normalize(providerID, id string) string {
	switch {
	case catalog.IsBedrockPathStyle(providerID):
		return sharedllm.NormalizeBedrockModel(id)
	case catalog.IsVertexPathStyle(providerID):
		return sharedllm.NormalizeVertexModel(id)
	}
	return id
}

// empty reports whether the sync found nothing worth a reviewer's look.
func (r *report) empty() bool {
	return len(r.sections) == 0
}

func (r *report) markdown() string {
	var b strings.Builder
	b.WriteString("Nightly sync of `management/internals/modules/agentnetwork/catalog/models.json` from models.dev, cross-checked against LiteLLM.\n")
	b.WriteString("Rates are USD per 1M tokens. Review each ⚠️ before merging: these rates feed cost metering and USD budgets.\n")
	if r.empty() {
		b.WriteString("\nNothing to report.\n")
		return b.String()
	}
	for _, s := range sectionTitles {
		items := r.sections[s.key]
		if len(items) == 0 {
			continue
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].provider != items[j].provider {
				return items[i].provider < items[j].provider
			}
			return items[i].model < items[j].model
		})
		fmt.Fprintf(&b, "\n### %s\n\n", s.title)
		for _, it := range items {
			fmt.Fprintf(&b, "- `%s` `%s`: %s\n", it.provider, it.model, it.detail)
		}
	}
	return b.String()
}
