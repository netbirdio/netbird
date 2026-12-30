package handlers

import (
	"net/http"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/types"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
)

// addAgentConfigEndpoints registers the self-service agent-config route. It is
// authenticated-only with no role gate: the providers in the response are scoped
// strictly to the caller.
func (h *handler) addAgentConfigEndpoints(router *mux.Router) {
	router.HandleFunc("/agent-network/agent-config", permissions.WrapHandler(h.getAgentConfig)).Methods("GET", "OPTIONS")
}

func (h *handler) getAgentConfig(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	setup, err := h.manager.GetAgentConfigForUser(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, agentConfigToAPI(setup))
}

func agentConfigToAPI(setup *types.AgentConfig) api.AgentNetworkAgentConfig {
	providers := make([]api.AgentNetworkAgentConfigProvider, 0, len(setup.Providers))
	for _, p := range setup.Providers {
		providers = append(providers, api.AgentNetworkAgentConfigProvider{
			Name:             p.Name,
			CatalogId:        p.CatalogID,
			ApiFlavor:        p.APIFlavor,
			AllModelsAllowed: p.AllModelsAllowed,
			Models:           p.Models,
		})
	}
	return api.AgentNetworkAgentConfig{
		Configured: setup.Configured,
		Endpoint:   setup.Endpoint,
		Providers:  providers,
	}
}
