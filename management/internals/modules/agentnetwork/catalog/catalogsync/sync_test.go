package main

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/catalog"
)

// models.yaml decides which models are offered; models.json must carry the
// same lineup. Editing the yaml without running catalogsync fails here.
func TestModelsJSONMatchesYAML(t *testing.T) {
	specData, err := os.ReadFile("../models.yaml")
	require.NoError(t, err)
	sp, err := parseSpec(specData)
	require.NoError(t, err)
	jsonData, err := os.ReadFile("../models.json")
	require.NoError(t, err)
	generated, err := catalog.ParseModels(jsonData)
	require.NoError(t, err)

	require.Len(t, generated.Providers, len(sp.Providers), "models.json and models.yaml must list the same providers")
	for providerID, p := range sp.Providers {
		got := generated.Providers[providerID]
		require.Len(t, got, len(p.Models), "%s: model count differs; run catalogsync", providerID)
		for i, m := range p.Models {
			assert.Equal(t, m.ID, got[i].ID, "%s: model order or id differs; run catalogsync", providerID)
			assert.Equal(t, m.Label, got[i].Label, "%s/%s: label differs; run catalogsync", providerID, m.ID)
		}
	}
}

// fixture builds a one-provider world: openai_api (OpenAI pricing surface)
// with one model, a models.dev quote (per 1M) and a LiteLLM quote (per token).
type fixture struct {
	mdIn, mdOut, mdCache float64
	llIn, llOut          float64
	noMD, noLL           bool
	prev                 *catalog.Model
	pin                  *pin
}

func (f fixture) run(t *testing.T) (catalog.Model, *report, error) {
	t.Helper()
	sp := spec{Providers: map[string]providerSpec{
		"openai_api": {ModelsDev: "openai", Models: []modelSpec{{ID: "m1", Label: "Model 1", Pin: f.pin}}},
	}}

	md := `{"openai":{"models":{}}}`
	if !f.noMD {
		md = mustJSON(t, map[string]any{"openai": map[string]any{"models": map[string]any{"m1": map[string]any{
			"cost":  map[string]any{"input": f.mdIn, "output": f.mdOut, "cache_read": f.mdCache},
			"limit": map[string]any{"context": 400000},
		}}}})
	}
	ll := `{}`
	if !f.noLL {
		ll = mustJSON(t, map[string]any{"m1": map[string]any{
			"input_cost_per_token": f.llIn, "output_cost_per_token": f.llOut, "max_input_tokens": 272000,
		}})
	}
	var src sources
	require.NoError(t, json.Unmarshal([]byte(md), &src.md))
	require.NoError(t, json.Unmarshal([]byte(ll), &src.ll))

	prev := catalog.ModelsFile{Providers: map[string][]catalog.Model{}}
	if f.prev != nil {
		prev.Providers["openai_api"] = []catalog.Model{*f.prev}
	}
	rep := newReport(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	out, err := syncCatalog(sp, src, prev, rep)
	if err != nil {
		return catalog.Model{}, rep, err
	}
	return out.Providers["openai_api"][0], rep, nil
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

var previous = &catalog.Model{ID: "m1", Label: "Old label", InputPer1k: 0.003, OutputPer1k: 0.015, ContextWindow: 128000}

func TestSync_AgreeingSourcesUpdateRates(t *testing.T) {
	got, rep, err := fixture{mdIn: 2, mdOut: 10, mdCache: 0.2, llIn: 0.000002, llOut: 0.00001, prev: previous}.run(t)
	require.NoError(t, err)

	assert.Equal(t, catalog.Model{
		ID: "m1", Label: "Model 1",
		InputPer1k: 0.002, OutputPer1k: 0.01, CachedInputPer1k: 0.0002,
		ContextWindow: 400000,
	}, got, "models.dev rates in per-1k units, cache read on the OpenAI field, label from models.yaml")
	require.Len(t, rep.sections["changed"], 1)
	assert.Contains(t, rep.sections["changed"][0].detail, "⚠️", "a 33% price drop must be flagged")
}

func TestSync_DisagreeingSourcesKeepCurrentValue(t *testing.T) {
	got, rep, err := fixture{mdIn: 5.5, mdOut: 27.5, llIn: 0.000005, llOut: 0.000025, prev: previous}.run(t)
	require.NoError(t, err)

	assert.Equal(t, previous.InputPer1k, got.InputPer1k, "a disagreement must not move the billed rate")
	assert.Equal(t, previous.OutputPer1k, got.OutputPer1k)
	assert.Equal(t, "Model 1", got.Label, "labels always follow models.yaml")
	require.Len(t, rep.sections["kept"], 1)
	assert.Contains(t, rep.sections["kept"][0].detail, "sources disagree")
	assert.Empty(t, rep.sections["changed"], "only the label moved, which is not a rate change")
}

func TestSync_SingleSourceIsUsedAndReported(t *testing.T) {
	got, rep, err := fixture{noMD: true, llIn: 0.000001, llOut: 0.000004, prev: previous}.run(t)
	require.NoError(t, err)

	assert.Equal(t, 0.001, got.InputPer1k)
	assert.Equal(t, 0.004, got.OutputPer1k)
	assert.Equal(t, 272000, got.ContextWindow, "context falls back to LiteLLM's max_input_tokens")
	require.Len(t, rep.sections["single"], 1)
	assert.Equal(t, "LiteLLM only", rep.sections["single"][0].detail)
}

func TestSync_UnknownModelKeepsCurrentValue(t *testing.T) {
	got, rep, err := fixture{noMD: true, noLL: true, prev: previous}.run(t)
	require.NoError(t, err)

	assert.Equal(t, previous.InputPer1k, got.InputPer1k)
	assert.Equal(t, previous.ContextWindow, got.ContextWindow)
	require.Len(t, rep.sections["kept"], 1)
}

func TestSync_NewUnknownModelNeedsAPin(t *testing.T) {
	_, _, err := fixture{noMD: true, noLL: true}.run(t)
	assert.ErrorContains(t, err, "add a pin", "a new model nobody can price must fail rather than bill at zero")
}

func TestSync_ZeroPriceFromASourceIsRejected(t *testing.T) {
	got, rep, err := fixture{noLL: true, prev: previous}.run(t)
	require.NoError(t, err)

	assert.Equal(t, previous.InputPer1k, got.InputPer1k, "a source zeroing a priced model must not stop billing")
	require.Len(t, rep.sections["kept"], 1)
	assert.Contains(t, rep.sections["kept"][0].detail, "zero price")
}

func TestSync_PinOverridesSources(t *testing.T) {
	p := &pin{InputPer1k: 0.0005, OutputPer1k: 0.0015, ContextWindow: 262144}
	got, _, err := fixture{mdIn: 0.7, mdOut: 2.1, llIn: 0.0000007, llOut: 0.0000021, prev: previous, pin: p}.run(t)
	require.NoError(t, err)

	assert.Equal(t, catalog.Model{ID: "m1", Label: "Model 1", InputPer1k: 0.0005, OutputPer1k: 0.0015, ContextWindow: 262144}, got)
}

func TestToModel_CacheFieldsFollowPricingSurfaces(t *testing.T) {
	q := quote{Input: 0.003, Output: 0.015, CacheRead: 0.0003, CacheWrite: 0.00375}
	m := modelSpec{ID: "m", Label: "M"}

	openai := toModel(m, q, []string{"openai"})
	assert.Equal(t, 0.0003, openai.CachedInputPer1k)
	assert.Zero(t, openai.CacheReadPer1k, "the OpenAI surface has no additive cache buckets")
	assert.Zero(t, openai.CacheCreationPer1k)

	anthropic := toModel(m, q, []string{"anthropic"})
	assert.Zero(t, anthropic.CachedInputPer1k)
	assert.Equal(t, 0.0003, anthropic.CacheReadPer1k)
	assert.Equal(t, 0.00375, anthropic.CacheCreationPer1k)

	both := toModel(m, q, []string{"openai", "anthropic"})
	assert.Equal(t, 0.0003, both.CachedInputPer1k, "kimi-style providers fill both shapes")
	assert.Equal(t, 0.0003, both.CacheReadPer1k)
}

func TestReport_DropsUnsafeUpstreamIDs(t *testing.T) {
	rep := newReport(time.Now())
	rep.add("upstream", "openai_api", "gpt-6 @someone [x](http://evil)", "released today")
	rep.add("upstream", "openai_api", "gpt-6", "released today")

	require.Len(t, rep.sections["upstream"], 1, "ids that could render as markdown or mentions are skipped")
	assert.Equal(t, "gpt-6", rep.sections["upstream"][0].model)
}

func TestReport_RetirementWindow(t *testing.T) {
	rep := newReport(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	rep.retirement("p", "past", quote{Retires: "2026-11-01"})
	rep.retirement("p", "soon", quote{Retires: "2027-01-15"})
	rep.retirement("p", "later", quote{Retires: "2027-09-01"})
	rep.retirement("p", "flagged", quote{Deprecated: true})

	var got []string
	for _, it := range rep.sections["deprecated"] {
		got = append(got, it.model)
	}
	assert.Equal(t, []string{"past", "soon", "flagged"}, got, "dates beyond the notice window are not reported")
}
