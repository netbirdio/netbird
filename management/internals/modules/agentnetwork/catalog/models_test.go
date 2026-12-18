package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The embedded file is generated; a hand edit or a merge that bypasses the
// generator shows up as non-canonical formatting.
func TestModelsJSONIsCanonical(t *testing.T) {
	f, err := ParseModels(modelsJSON)
	require.NoError(t, err)

	out, err := MarshalModels(f)
	require.NoError(t, err)
	assert.Equal(t, string(modelsJSON), string(out),
		"models.json must be the generator's output; regenerate with catalogsync instead of editing it")
}

func TestModelsAttachedToProviders(t *testing.T) {
	f, err := ParseModels(modelsJSON)
	require.NoError(t, err)
	for providerID, models := range f.Providers {
		p, ok := Lookup(providerID)
		require.True(t, ok)
		assert.Equal(t, models, p.Models, "%s must expose exactly the models in models.json", providerID)
	}

	gateway, ok := Lookup("litellm_proxy")
	require.True(t, ok)
	assert.NotNil(t, gateway.Models, "providers without models still get an empty, non-nil list")
	assert.Empty(t, gateway.Models)
}

func TestParseModelsRejectsBadInput(t *testing.T) {
	cases := map[string]string{
		"unknown provider": `{"providers":{"nope":[{"id":"m","label":"M","input_per_1k":1,"output_per_1k":1,"context_window":1}]}}`,
		"empty id":         `{"providers":{"openai_api":[{"id":"","label":"M","input_per_1k":1,"output_per_1k":1,"context_window":1}]}}`,
		"duplicate id":     `{"providers":{"openai_api":[{"id":"m","label":"M","input_per_1k":1,"output_per_1k":1,"context_window":1},{"id":"m","label":"M","input_per_1k":1,"output_per_1k":1,"context_window":1}]}}`,
		"negative rate":    `{"providers":{"openai_api":[{"id":"m","label":"M","input_per_1k":-1,"output_per_1k":1,"context_window":1}]}}`,
		"unknown field":    `{"providers":{"openai_api":[{"id":"m","label":"M","input_per_1k":1,"output_per_1k":1,"context_window":1,"price":2}]}}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseModels([]byte(doc))
			assert.Error(t, err)
		})
	}
}
