package rest

import (
	"context"
	"net/url"

	"github.com/netbirdio/netbird/shared/management/http/apiv1alpha1"
)

// V1Alpha1UsersListOptions filters V1Alpha1UsersAPI.List.
type V1Alpha1UsersListOptions struct {
	// ServiceUser, when set, restricts the result to service users (true) or
	// regular users (false).
	ServiceUser *bool
}

func (o *V1Alpha1UsersListOptions) values() url.Values {
	if o == nil {
		return nil
	}
	q := url.Values{}
	addQueryBool(q, "service_user", o.ServiceUser)
	return q
}

// V1Alpha1UsersAPI preview (alpha) users APIs that may change without notice.
// Do not use directly, access it through Client.V1Alpha1.Users.
type V1Alpha1UsersAPI struct {
	c *Client
}

// List lists users. A nil opts applies no filters.
func (a *V1Alpha1UsersAPI) List(ctx context.Context, opts *V1Alpha1UsersListOptions) ([]apiv1alpha1.User, error) {
	resp, err := a.c.v1alpha1Request(ctx, "GET", "/users", nil, opts.values())
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	return parseResponse[[]apiv1alpha1.User](resp)
}

// Create creates a user or service user.
func (a *V1Alpha1UsersAPI) Create(ctx context.Context, request apiv1alpha1.UserCreateRequest) (*apiv1alpha1.User, error) {
	return a.do(ctx, "POST", "/users", request)
}

// Update updates a user.
func (a *V1Alpha1UsersAPI) Update(ctx context.Context, userID string, request apiv1alpha1.UserRequest) (*apiv1alpha1.User, error) {
	return a.do(ctx, "PUT", "/users/"+url.PathEscape(userID), request)
}

// Delete deletes a user.
func (a *V1Alpha1UsersAPI) Delete(ctx context.Context, userID string) error {
	resp, err := a.c.v1alpha1Request(ctx, "DELETE", "/users/"+url.PathEscape(userID), nil, nil)
	if err != nil {
		return err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	return nil
}

func (a *V1Alpha1UsersAPI) do(ctx context.Context, method, path string, request any) (*apiv1alpha1.User, error) {
	resp, err := a.c.v1alpha1Request(ctx, method, path, request, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[apiv1alpha1.User](resp)
	return &ret, err
}
