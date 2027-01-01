package routemanager

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewManagerInitializesRouteSelector(t *testing.T) {
	m := NewManager(ManagerConfig{
		Context:             context.Background(),
		DisableClientRoutes: true,
	})
	t.Cleanup(func() { m.Stop(nil) })

	assert.NotNil(t, m.GetRouteSelector(), "route selector must be ready before interface creation")
}

func TestInitInitializesRouteSelector(t *testing.T) {
	m := &DefaultManager{disableClientRoutes: true}
	require.Nil(t, m.GetRouteSelector(), "precondition: selector starts unset when NewManager is bypassed")

	require.NoError(t, m.Init())
	assert.NotNil(t, m.GetRouteSelector(), "Init must initialize the route selector")
}
