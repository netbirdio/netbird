package rest

import (
	"context"
	"net/url"

	"github.com/netbirdio/netbird/shared/management/http/apiv1alpha1"
)

// V1Alpha1GroupsAPI preview (alpha) groups APIs that may change without
// notice. Do not use directly, access it through Client.V1Alpha1.Groups.
type V1Alpha1GroupsAPI struct {
	c *Client
}

// List lists all groups.
func (a *V1Alpha1GroupsAPI) List(ctx context.Context) ([]apiv1alpha1.Group, error) {
	return a.list(ctx, nil)
}

// GetByName gets a group by name. It returns ErrGroupNotFound when no group
// matches, including for an empty name.
func (a *V1Alpha1GroupsAPI) GetByName(ctx context.Context, groupName string) (*apiv1alpha1.Group, error) {
	// The server ignores an empty name filter and lists every group.
	if groupName == "" {
		return nil, ErrGroupNotFound
	}
	ret, err := a.list(ctx, url.Values{"name": {groupName}})
	if err != nil {
		if IsNotFound(err) {
			return nil, ErrGroupNotFound
		}
		return nil, err
	}
	if len(ret) == 0 {
		return nil, ErrGroupNotFound
	}
	return &ret[0], nil
}

func (a *V1Alpha1GroupsAPI) list(ctx context.Context, query url.Values) ([]apiv1alpha1.Group, error) {
	resp, err := a.c.v1alpha1Request(ctx, "GET", "/groups", nil, query)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	return parseResponse[[]apiv1alpha1.Group](resp)
}

// Get gets a group.
func (a *V1Alpha1GroupsAPI) Get(ctx context.Context, groupID string) (*apiv1alpha1.Group, error) {
	return a.do(ctx, "GET", "/groups/"+url.PathEscape(groupID), nil)
}

// Create creates a group.
func (a *V1Alpha1GroupsAPI) Create(ctx context.Context, request apiv1alpha1.GroupRequest) (*apiv1alpha1.Group, error) {
	return a.do(ctx, "POST", "/groups", request)
}

// Update updates a group.
func (a *V1Alpha1GroupsAPI) Update(ctx context.Context, groupID string, request apiv1alpha1.GroupRequest) (*apiv1alpha1.Group, error) {
	return a.do(ctx, "PUT", "/groups/"+url.PathEscape(groupID), request)
}

// Delete deletes a group.
func (a *V1Alpha1GroupsAPI) Delete(ctx context.Context, groupID string) error {
	resp, err := a.c.v1alpha1Request(ctx, "DELETE", "/groups/"+url.PathEscape(groupID), nil, nil)
	if err != nil {
		return err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	return nil
}

// AddPeers adds peers to a group and returns the updated group.
func (a *V1Alpha1GroupsAPI) AddPeers(ctx context.Context, groupID string, peerIDs []string) (*apiv1alpha1.Group, error) {
	return a.do(ctx, "POST", "/groups/"+url.PathEscape(groupID)+"/peers", apiv1alpha1.GroupPeersRequest{PeerIds: peerIDs})
}

// RemovePeers removes peers from a group and returns the updated group.
func (a *V1Alpha1GroupsAPI) RemovePeers(ctx context.Context, groupID string, peerIDs []string) (*apiv1alpha1.Group, error) {
	return a.do(ctx, "DELETE", "/groups/"+url.PathEscape(groupID)+"/peers", apiv1alpha1.GroupPeersRequest{PeerIds: peerIDs})
}

func (a *V1Alpha1GroupsAPI) do(ctx context.Context, method, path string, request any) (*apiv1alpha1.Group, error) {
	resp, err := a.c.v1alpha1Request(ctx, method, path, request, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[apiv1alpha1.Group](resp)
	return &ret, err
}
