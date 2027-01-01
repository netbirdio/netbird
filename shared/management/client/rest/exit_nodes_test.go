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
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
)

var (
	testExitNode = api.ExitNode{
		Id:      "Test",
		Name:    "Test",
		Enabled: true,
		Peers:   []api.ExitNodePeer{{PeerId: "ct286bi7qv930dsrrug0", Metric: 100, Enabled: true}},
	}
)

func TestExitNodes_List_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes", func(w http.ResponseWriter, r *http.Request) {
			retBytes, _ := json.Marshal([]api.ExitNode{testExitNode})
			_, err := w.Write(retBytes)
			require.NoError(t, err)
		})
		ret, err := c.ExitNodes.List(context.Background())
		require.NoError(t, err)
		assert.Len(t, ret, 1)
		assert.Equal(t, testExitNode, ret[0])
	})
}

func TestExitNodes_List_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes", func(w http.ResponseWriter, r *http.Request) {
			retBytes, _ := json.Marshal(util.ErrorResponse{Message: "No", Code: 400})
			w.WriteHeader(400)
			_, err := w.Write(retBytes)
			require.NoError(t, err)
		})
		ret, err := c.ExitNodes.List(context.Background())
		assert.Error(t, err)
		assert.Equal(t, "No", err.Error())
		assert.Empty(t, ret)
	})
}

func TestExitNodes_Get_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes/Test", func(w http.ResponseWriter, r *http.Request) {
			retBytes, _ := json.Marshal(testExitNode)
			_, err := w.Write(retBytes)
			require.NoError(t, err)
		})
		ret, err := c.ExitNodes.Get(context.Background(), "Test")
		require.NoError(t, err)
		assert.Equal(t, testExitNode, *ret)
	})
}

func TestExitNodes_Get_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes/Test", func(w http.ResponseWriter, r *http.Request) {
			retBytes, _ := json.Marshal(util.ErrorResponse{Message: "No", Code: 400})
			w.WriteHeader(400)
			_, err := w.Write(retBytes)
			require.NoError(t, err)
		})
		ret, err := c.ExitNodes.Get(context.Background(), "Test")
		assert.Error(t, err)
		assert.Equal(t, "No", err.Error())
		assert.Empty(t, ret)
	})
}

func TestExitNodes_Create_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "POST", r.Method)
			reqBytes, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			var req api.PostApiExitNodesJSONRequestBody
			err = json.Unmarshal(reqBytes, &req)
			require.NoError(t, err)
			assert.Equal(t, "meow", req.Name)
			retBytes, _ := json.Marshal(testExitNode)
			_, err = w.Write(retBytes)
			require.NoError(t, err)
		})
		ret, err := c.ExitNodes.Create(context.Background(), api.PostApiExitNodesJSONRequestBody{
			Name: "meow",
		})
		require.NoError(t, err)
		assert.Equal(t, testExitNode, *ret)
	})
}

func TestExitNodes_Create_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes", func(w http.ResponseWriter, r *http.Request) {
			retBytes, _ := json.Marshal(util.ErrorResponse{Message: "No", Code: 400})
			w.WriteHeader(400)
			_, err := w.Write(retBytes)
			require.NoError(t, err)
		})
		ret, err := c.ExitNodes.Create(context.Background(), api.PostApiExitNodesJSONRequestBody{
			Name: "meow",
		})
		assert.Error(t, err)
		assert.Equal(t, "No", err.Error())
		assert.Nil(t, ret)
	})
}

func TestExitNodes_Update_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "PUT", r.Method)
			reqBytes, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			var req api.PutApiExitNodesExitNodeIdJSONRequestBody
			err = json.Unmarshal(reqBytes, &req)
			require.NoError(t, err)
			assert.Equal(t, "meow", req.Name)
			retBytes, _ := json.Marshal(testExitNode)
			_, err = w.Write(retBytes)
			require.NoError(t, err)
		})
		ret, err := c.ExitNodes.Update(context.Background(), "Test", api.PutApiExitNodesExitNodeIdJSONRequestBody{
			Name: "meow",
		})
		require.NoError(t, err)
		assert.Equal(t, testExitNode, *ret)
	})
}

func TestExitNodes_Update_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes/Test", func(w http.ResponseWriter, r *http.Request) {
			retBytes, _ := json.Marshal(util.ErrorResponse{Message: "No", Code: 400})
			w.WriteHeader(400)
			_, err := w.Write(retBytes)
			require.NoError(t, err)
		})
		ret, err := c.ExitNodes.Update(context.Background(), "Test", api.PutApiExitNodesExitNodeIdJSONRequestBody{
			Name: "meow",
		})
		assert.Error(t, err)
		assert.Equal(t, "No", err.Error())
		assert.Nil(t, ret)
	})
}

func TestExitNodes_Delete_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "DELETE", r.Method)
			w.WriteHeader(200)
		})
		err := c.ExitNodes.Delete(context.Background(), "Test")
		require.NoError(t, err)
	})
}

func TestExitNodes_Delete_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes/Test", func(w http.ResponseWriter, r *http.Request) {
			retBytes, _ := json.Marshal(util.ErrorResponse{Message: "Not found", Code: 404})
			w.WriteHeader(404)
			_, err := w.Write(retBytes)
			require.NoError(t, err)
		})
		err := c.ExitNodes.Delete(context.Background(), "Test")
		assert.Error(t, err)
		assert.Equal(t, "Not found", err.Error())
	})
}

func TestExitNodes_Delete_EscapesID(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/exit-nodes/", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/api/exit-nodes/abc%3Fx", r.URL.EscapedPath())
			assert.Empty(t, r.URL.RawQuery)
			w.WriteHeader(200)
		})
		err := c.ExitNodes.Delete(context.Background(), "abc?x")
		require.NoError(t, err)
	})
}
