package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
)

// V1Alpha1API groups the preview (alpha) APIs served under /api/v1alpha1.
// These APIs may change or be removed without notice, do not rely on them in
// production tooling. Do not use directly, access it through Client.V1Alpha1.
type V1Alpha1API struct {
	// Groups preview (alpha) groups APIs
	Groups *V1Alpha1GroupsAPI

	// Peers preview (alpha) peers APIs
	Peers *V1Alpha1PeersAPI

	// Users preview (alpha) users APIs
	Users *V1Alpha1UsersAPI
}

func newV1Alpha1API(c *Client) *V1Alpha1API {
	return &V1Alpha1API{
		Groups: &V1Alpha1GroupsAPI{c},
		Peers:  &V1Alpha1PeersAPI{c},
		Users:  &V1Alpha1UsersAPI{c},
	}
}

const v1alpha1Path = "/api/v1alpha1"

func addQueryString(q url.Values, key, value string) {
	if value != "" {
		q.Set(key, value)
	}
}

func addQueryStrings(q url.Values, key string, values []string) {
	for _, v := range values {
		if v != "" {
			q.Add(key, v)
		}
	}
}

func addQueryInt(q url.Values, key string, value int) {
	if value != 0 {
		q.Set(key, strconv.Itoa(value))
	}
}

func addQueryBool(q url.Values, key string, value *bool) {
	if value != nil {
		q.Set(key, strconv.FormatBool(*value))
	}
}

// v1alpha1Request sends a request below /api/v1alpha1. A non-nil request is
// sent as the JSON body.
func (c *Client) v1alpha1Request(ctx context.Context, method, path string, request any, query url.Values) (*http.Response, error) {
	if request == nil {
		return c.newRequestValues(ctx, method, v1alpha1Path+path, nil, query)
	}
	requestBytes, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	return c.newRequestValues(ctx, method, v1alpha1Path+path, bytes.NewReader(requestBytes), query)
}
