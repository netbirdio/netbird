package v1alpha1

import (
	"context"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	peersmodule "github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/api/v1alpha1/peers"
	"github.com/netbirdio/netbird/management/server/api/v1alpha1/users"
	"github.com/netbirdio/netbird/shared/management/http/apiv1alpha1"
)

func NewAPIV1Handler(
	ctx context.Context,
	router *mux.Router,
	accountManager account.Manager,
	peerManager peersmodule.Manager,
	networkMapController network_map.Controller,
	permissionsManager permissions.Manager) (http.Handler, error) {

	v1validatorMiddleware, err := apiv1alpha1.CreateV1ApiValidatingMiddleware()
	if err != nil {
		return nil, err
	}

	router.Use(v1validatorMiddleware.Handler)

	peersHandler := peers.NewHandler(accountManager, peerManager, networkMapController, permissionsManager)
	_ = peersHandler.WithEndpointsForRouter(router)

	usersHandler := users.NewHandler(accountManager, permissionsManager)
	return usersHandler.WithEndpointsForRouter(router), nil
}
