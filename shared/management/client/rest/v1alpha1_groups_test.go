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

var testV1Alpha1Group = apiv1alpha1.Group{
	GroupMinimum: apiv1alpha1.GroupMinimum{Id: "Test", Name: "wow"},
	Peers:        []string{"p1"},
	Resources:    []apiv1alpha1.Resource{},
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	w.WriteHeader(status)
	_, err = w.Write(b)
	require.NoError(t, err)
}

func TestV1Alpha1Groups_List_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Empty(t, r.URL.RawQuery)
			writeJSON(t, w, 200, []apiv1alpha1.Group{testV1Alpha1Group})
		})
		ret, err := c.V1Alpha1.Groups.List(context.Background())
		require.NoError(t, err)
		require.Len(t, ret, 1)
		assert.Equal(t, testV1Alpha1Group, ret[0])
	})
}

func TestV1Alpha1Groups_List_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		ret, err := c.V1Alpha1.Groups.List(context.Background())
		require.Error(t, err)
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, "No", apiErr.Message)
		assert.Equal(t, 400, apiErr.StatusCode)
		assert.Empty(t, ret)
	})
}

func TestV1Alpha1Groups_GetByName_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Equal(t, "name=a+b%26c", r.URL.RawQuery)
			writeJSON(t, w, 200, []apiv1alpha1.Group{testV1Alpha1Group})
		})
		ret, err := c.V1Alpha1.Groups.GetByName(context.Background(), "a b&c")
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1Group, *ret)
	})
}

func TestV1Alpha1Groups_GetByName_404(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 404, util.ErrorResponse{Message: "group not found", Code: 404})
		})
		ret, err := c.V1Alpha1.Groups.GetByName(context.Background(), "missing")
		assert.ErrorIs(t, err, rest.ErrGroupNotFound)
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Groups_GetByName_Empty(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 200, []apiv1alpha1.Group{})
		})
		ret, err := c.V1Alpha1.Groups.GetByName(context.Background(), "missing")
		assert.ErrorIs(t, err, rest.ErrGroupNotFound)
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Groups_GetByName_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 500, util.ErrorResponse{Message: "boom", Code: 500})
		})
		ret, err := c.V1Alpha1.Groups.GetByName(context.Background(), "x")
		require.Error(t, err)
		assert.NotErrorIs(t, err, rest.ErrGroupNotFound)
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 500, apiErr.StatusCode)
		assert.Equal(t, "boom", apiErr.Message)
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Groups_Get_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Empty(t, r.URL.RawQuery)
			writeJSON(t, w, 200, testV1Alpha1Group)
		})
		ret, err := c.V1Alpha1.Groups.Get(context.Background(), "Test")
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1Group, *ret)
	})
}

func TestV1Alpha1Groups_Get_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 404, util.ErrorResponse{Message: "No", Code: 404})
		})
		ret, err := c.V1Alpha1.Groups.Get(context.Background(), "Test")
		require.Error(t, err)
		assert.Equal(t, "No", err.Error())
		assert.True(t, rest.IsNotFound(err))
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Groups_Create_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			var req apiv1alpha1.GroupRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, apiv1alpha1.GroupRequest{Name: "wow", Peers: []string{"p1"}}, req)
			writeJSON(t, w, 200, testV1Alpha1Group)
		})
		ret, err := c.V1Alpha1.Groups.Create(context.Background(), apiv1alpha1.GroupRequest{Name: "wow", Peers: []string{"p1"}})
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1Group, *ret)
	})
}

func TestV1Alpha1Groups_Create_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		_, err := c.V1Alpha1.Groups.Create(context.Background(), apiv1alpha1.GroupRequest{Name: "wow"})
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 400, apiErr.StatusCode)
		assert.Equal(t, "No", apiErr.Message)
	})
}

func TestV1Alpha1Groups_Update_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "PUT", r.Method)
			var req apiv1alpha1.GroupRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, apiv1alpha1.GroupRequest{Name: "renamed"}, req)
			writeJSON(t, w, 200, testV1Alpha1Group)
		})
		ret, err := c.V1Alpha1.Groups.Update(context.Background(), "Test", apiv1alpha1.GroupRequest{Name: "renamed"})
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1Group, *ret)
	})
}

func TestV1Alpha1Groups_Update_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		_, err := c.V1Alpha1.Groups.Update(context.Background(), "Test", apiv1alpha1.GroupRequest{Name: "x"})
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 400, apiErr.StatusCode)
	})
}

func TestV1Alpha1Groups_Delete_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "DELETE", r.Method)
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			assert.Empty(t, body, "delete must not send a body")
			writeJSON(t, w, 200, util.EmptyObject{})
		})
		require.NoError(t, c.V1Alpha1.Groups.Delete(context.Background(), "Test"))
	})
}

func TestV1Alpha1Groups_Delete_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		err := c.V1Alpha1.Groups.Delete(context.Background(), "Test")
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, "No", apiErr.Message)
	})
}

func TestV1Alpha1Groups_AddPeers_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test/peers", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			var req apiv1alpha1.GroupPeersRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, []string{"p1", "p2"}, req.PeerIds)
			writeJSON(t, w, 200, testV1Alpha1Group)
		})
		ret, err := c.V1Alpha1.Groups.AddPeers(context.Background(), "Test", []string{"p1", "p2"})
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1Group, *ret)
	})
}

func TestV1Alpha1Groups_AddPeers_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test/peers", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 403, util.ErrorResponse{Message: "forbidden", Code: 403})
		})
		_, err := c.V1Alpha1.Groups.AddPeers(context.Background(), "Test", []string{"p1"})
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 403, apiErr.StatusCode)
		assert.Equal(t, "forbidden", apiErr.Message)
	})
}

func TestV1Alpha1Groups_RemovePeers_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test/peers", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "DELETE", r.Method)
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			var req apiv1alpha1.GroupPeersRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, []string{"p1"}, req.PeerIds)
			writeJSON(t, w, 200, testV1Alpha1Group)
		})
		ret, err := c.V1Alpha1.Groups.RemovePeers(context.Background(), "Test", []string{"p1"})
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1Group, *ret)
	})
}

func TestV1Alpha1Groups_RemovePeers_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/groups/Test/peers", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 404, util.ErrorResponse{Message: "No", Code: 404})
		})
		_, err := c.V1Alpha1.Groups.RemovePeers(context.Background(), "Test", []string{"p1"})
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 404, apiErr.StatusCode)
	})
}
