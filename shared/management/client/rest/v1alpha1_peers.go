package rest

import (
	"context"
	"net/url"

	"github.com/netbirdio/netbird/shared/management/http/apiv1alpha1"
)

// V1Alpha1PeersListOptions filters, sorts and paginates V1Alpha1PeersAPI.List.
// Zero values are omitted from the query, so the server defaults apply.
type V1Alpha1PeersListOptions struct {
	// Page is the page number, starting at 1.
	Page int
	// PageSize is the number of peers per page.
	PageSize int
	// UserID filters peers by the owning user.
	UserID string
	// IP filters peers by IP address.
	IP string
	// MAC filters peers by MAC address.
	MAC string
	// Name filters peers by name.
	Name string
	// Hostname filters peers by hostname.
	Hostname string
	// Kind filters peers by host kind, "server" or "user_device".
	Kind string
	// GroupIDs filters peers by group membership.
	GroupIDs []string
	// PeerIDs filters peers by their IDs.
	PeerIDs []string
	// OS filters peers by operating system, for example "linux" or "darwin".
	OS []string
	// SortBy orders the result. Each value is a field optionally followed by
	// a comma and the direction, for example "name,desc" or "last_seen,asc".
	// Valid fields are name, last_seen and version, the direction defaults to
	// asc. Earlier values take precedence.
	SortBy []string
	// Connected filters peers by connection status.
	Connected *bool
	// ApprovalRequired filters peers by their approval_required flag.
	ApprovalRequired *bool
}

func (o *V1Alpha1PeersListOptions) values() url.Values {
	if o == nil {
		return nil
	}
	q := url.Values{}
	addQueryInt(q, "page", o.Page)
	addQueryInt(q, "page_size", o.PageSize)
	addQueryString(q, "user_id", o.UserID)
	addQueryString(q, "ip", o.IP)
	addQueryString(q, "mac", o.MAC)
	addQueryString(q, "name", o.Name)
	addQueryString(q, "hostname", o.Hostname)
	addQueryString(q, "kind", o.Kind)
	addQueryStrings(q, "group_ids", o.GroupIDs)
	addQueryStrings(q, "peer_ids", o.PeerIDs)
	addQueryStrings(q, "os", o.OS)
	addQueryStrings(q, "sort_by", o.SortBy)
	addQueryBool(q, "connected", o.Connected)
	addQueryBool(q, "approval_required", o.ApprovalRequired)
	return q
}

// V1Alpha1PeersAPI preview (alpha) peers APIs that may change without notice.
// Do not use directly, access it through Client.V1Alpha1.Peers.
type V1Alpha1PeersAPI struct {
	c *Client
}

// List lists peers. A nil opts applies no filters.
func (a *V1Alpha1PeersAPI) List(ctx context.Context, opts *V1Alpha1PeersListOptions) (*apiv1alpha1.PeerBatch, error) {
	resp, err := a.c.v1alpha1Request(ctx, "GET", "/peers", nil, opts.values())
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[apiv1alpha1.PeerBatch](resp)
	return &ret, err
}

// Get gets a peer.
func (a *V1Alpha1PeersAPI) Get(ctx context.Context, peerID string) (*apiv1alpha1.Peer, error) {
	return a.do(ctx, "GET", peerID, nil)
}

// Update updates a peer.
func (a *V1Alpha1PeersAPI) Update(ctx context.Context, peerID string, request apiv1alpha1.PeerRequest) (*apiv1alpha1.Peer, error) {
	return a.do(ctx, "PUT", peerID, request)
}

// Delete deletes a peer.
func (a *V1Alpha1PeersAPI) Delete(ctx context.Context, peerID string) error {
	resp, err := a.c.v1alpha1Request(ctx, "DELETE", "/peers/"+url.PathEscape(peerID), nil, nil)
	if err != nil {
		return err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	return nil
}

func (a *V1Alpha1PeersAPI) do(ctx context.Context, method, peerID string, request any) (*apiv1alpha1.Peer, error) {
	resp, err := a.c.v1alpha1Request(ctx, method, "/peers/"+url.PathEscape(peerID), request, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[apiv1alpha1.Peer](resp)
	return &ret, err
}
