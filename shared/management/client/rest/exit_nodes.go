package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// ExitNodesAPI is the client for the exit nodes API. Do not use it directly.
type ExitNodesAPI struct {
	c *Client
}

// List lists all exit nodes.
// See more: https://docs.netbird.io/api/resources/exit-nodes#list-all-exit-nodes
func (a *ExitNodesAPI) List(ctx context.Context) ([]api.ExitNode, error) {
	resp, err := a.c.NewRequest(ctx, "GET", "/api/exit-nodes", nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[[]api.ExitNode](resp)
	return ret, err
}

// Get retrieves an exit node.
// See more: https://docs.netbird.io/api/resources/exit-nodes#retrieve-an-exit-node
func (a *ExitNodesAPI) Get(ctx context.Context, exitNodeID string) (*api.ExitNode, error) {
	resp, err := a.c.NewRequest(ctx, "GET", "/api/exit-nodes/"+url.PathEscape(exitNodeID), nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[api.ExitNode](resp)
	return &ret, err
}

// Create creates an exit node.
// See more: https://docs.netbird.io/api/resources/exit-nodes#create-an-exit-node
func (a *ExitNodesAPI) Create(ctx context.Context, request api.PostApiExitNodesJSONRequestBody) (*api.ExitNode, error) {
	requestBytes, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	resp, err := a.c.NewRequest(ctx, "POST", "/api/exit-nodes", bytes.NewReader(requestBytes), nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[api.ExitNode](resp)
	return &ret, err
}

// Update updates an exit node.
// See more: https://docs.netbird.io/api/resources/exit-nodes#update-an-exit-node
func (a *ExitNodesAPI) Update(ctx context.Context, exitNodeID string, request api.PutApiExitNodesExitNodeIdJSONRequestBody) (*api.ExitNode, error) {
	requestBytes, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	resp, err := a.c.NewRequest(ctx, "PUT", "/api/exit-nodes/"+url.PathEscape(exitNodeID), bytes.NewReader(requestBytes), nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[api.ExitNode](resp)
	return &ret, err
}

// Delete deletes an exit node and the policies that grant access to it.
// See more: https://docs.netbird.io/api/resources/exit-nodes#delete-an-exit-node-and-its-policies
func (a *ExitNodesAPI) Delete(ctx context.Context, exitNodeID string) error {
	resp, err := a.c.NewRequest(ctx, "DELETE", "/api/exit-nodes/"+url.PathEscape(exitNodeID), nil, nil)
	if err != nil {
		return err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}

	return nil
}
