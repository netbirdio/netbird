//go:build integration

package rest_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/apiv1alpha1"
	"github.com/netbirdio/netbird/shared/management/http/util"
)

var testV1Alpha1User = apiv1alpha1.User{
	Id:    "Test",
	Name:  "wow",
	Email: "wow@test.com",
	Role:  "admin",
}

func TestV1Alpha1Users_List_NoOptions(t *testing.T) {
	for name, opts := range map[string]*rest.V1Alpha1UsersListOptions{
		"nil":   nil,
		"empty": {},
	} {
		t.Run(name, func(t *testing.T) {
			withMockClient(func(c *rest.Client, mux *http.ServeMux) {
				mux.HandleFunc("/api/v1alpha1/users", func(w http.ResponseWriter, r *http.Request) {
					assert.Equal(t, "GET", r.Method)
					assert.Empty(t, r.URL.RawQuery)
					writeJSON(t, w, 200, []apiv1alpha1.User{testV1Alpha1User})
				})
				ret, err := c.V1Alpha1.Users.List(context.Background(), opts)
				require.NoError(t, err)
				require.Len(t, ret, 1)
				assert.Equal(t, testV1Alpha1User, ret[0])
			})
		})
	}
}

func TestV1Alpha1Users_List_ServiceUser(t *testing.T) {
	for _, value := range []bool{true, false} {
		withMockClient(func(c *rest.Client, mux *http.ServeMux) {
			mux.HandleFunc("/api/v1alpha1/users", func(w http.ResponseWriter, r *http.Request) {
				if value {
					assert.Equal(t, "service_user=true", r.URL.RawQuery)
				} else {
					assert.Equal(t, "service_user=false", r.URL.RawQuery)
				}
				writeJSON(t, w, 200, []apiv1alpha1.User{})
			})
			ret, err := c.V1Alpha1.Users.List(context.Background(), &rest.V1Alpha1UsersListOptions{ServiceUser: ptr(value)})
			require.NoError(t, err)
			assert.Empty(t, ret)
		})
	}
}

func TestV1Alpha1Users_List_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/users", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		ret, err := c.V1Alpha1.Users.List(context.Background(), nil)
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, "No", apiErr.Message)
		assert.Equal(t, 400, apiErr.StatusCode)
		assert.Empty(t, ret)
	})
}

func TestV1Alpha1Users_Create_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/users", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			var req apiv1alpha1.UserCreateRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, apiv1alpha1.UserCreateRequest{
				Email: ptr("wow@test.com"), Name: ptr("wow"), Role: "admin", AutoGroups: []string{"g1"},
			}, req)
			writeJSON(t, w, 200, testV1Alpha1User)
		})
		ret, err := c.V1Alpha1.Users.Create(context.Background(), apiv1alpha1.UserCreateRequest{
			Email: ptr("wow@test.com"), Name: ptr("wow"), Role: "admin", AutoGroups: []string{"g1"},
		})
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1User, *ret)
	})
}

func TestV1Alpha1Users_Create_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/users", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		ret, err := c.V1Alpha1.Users.Create(context.Background(), apiv1alpha1.UserCreateRequest{Role: "admin"})
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 400, apiErr.StatusCode)
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Users_Update_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/users/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "PUT", r.Method)
			var req apiv1alpha1.UserRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, apiv1alpha1.UserRequest{Role: "user", AutoGroups: []string{"g1"}, IsBlocked: true}, req)
			writeJSON(t, w, 200, testV1Alpha1User)
		})
		ret, err := c.V1Alpha1.Users.Update(context.Background(), "Test", apiv1alpha1.UserRequest{
			Role: "user", AutoGroups: []string{"g1"}, IsBlocked: true,
		})
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1User, *ret)
	})
}

func TestV1Alpha1Users_Update_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/users/Test", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 404, util.ErrorResponse{Message: "No", Code: 404})
		})
		ret, err := c.V1Alpha1.Users.Update(context.Background(), "Test", apiv1alpha1.UserRequest{Role: "user"})
		require.Error(t, err)
		assert.True(t, rest.IsNotFound(err))
		assert.Equal(t, "No", err.Error())
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Users_Delete_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/users/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "DELETE", r.Method)
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			assert.Empty(t, body)
			writeJSON(t, w, 200, util.EmptyObject{})
		})
		require.NoError(t, c.V1Alpha1.Users.Delete(context.Background(), "Test"))
	})
}

func TestV1Alpha1Users_Delete_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/users/Test", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		err := c.V1Alpha1.Users.Delete(context.Background(), "Test")
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, "No", apiErr.Message)
	})
}
