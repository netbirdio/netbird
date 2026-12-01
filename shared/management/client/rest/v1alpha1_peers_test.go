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

var testV1Alpha1Peer = apiv1alpha1.Peer{
	PeerMinimum: apiv1alpha1.PeerMinimum{Id: "Test", Name: "wow"},
	Ip:          "100.64.0.1",
}

func TestV1Alpha1Peers_List_NilOptions(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		batch := apiv1alpha1.PeerBatch{PeerCount: 1, Page: 1, PageSize: 100, Peers: []apiv1alpha1.Peer{testV1Alpha1Peer}}
		mux.HandleFunc("/api/v1alpha1/peers", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Empty(t, r.URL.RawQuery)
			writeJSON(t, w, 200, batch)
		})
		ret, err := c.V1Alpha1.Peers.List(context.Background(), nil)
		require.NoError(t, err)
		assert.Equal(t, batch, *ret)
	})
}

func TestV1Alpha1Peers_List_ZeroOptionsOmitted(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers", func(w http.ResponseWriter, r *http.Request) {
			assert.Empty(t, r.URL.RawQuery)
			writeJSON(t, w, 200, apiv1alpha1.PeerBatch{})
		})
		_, err := c.V1Alpha1.Peers.List(context.Background(), &rest.V1Alpha1PeersListOptions{})
		require.NoError(t, err)
	})
}

func TestV1Alpha1Peers_List_AllOptions(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			// Repeated keys keep their order, the other keys are looked up by name.
			q := r.URL.Query()
			assert.Equal(t, []string{"2"}, q["page"])
			assert.Equal(t, []string{"50"}, q["page_size"])
			assert.Equal(t, []string{"u1"}, q["user_id"])
			assert.Equal(t, []string{"100.64.0.1"}, q["ip"])
			assert.Equal(t, []string{"aa:bb:cc:dd:ee:ff"}, q["mac"])
			assert.Equal(t, []string{"n"}, q["name"])
			assert.Equal(t, []string{"h"}, q["hostname"])
			assert.Equal(t, []string{"server"}, q["kind"])
			assert.Equal(t, []string{"g1", "g2"}, q["group_ids"])
			assert.Equal(t, []string{"p1", "p2"}, q["peer_ids"])
			assert.Equal(t, []string{"linux", "darwin"}, q["os"])
			assert.Equal(t, []string{"name,desc", "last_seen"}, q["sort_by"])
			assert.Equal(t, []string{"true"}, q["connected"])
			assert.Equal(t, []string{"false"}, q["approval_required"])
			assert.Len(t, q, 14)
			writeJSON(t, w, 200, apiv1alpha1.PeerBatch{})
		})
		_, err := c.V1Alpha1.Peers.List(context.Background(), &rest.V1Alpha1PeersListOptions{
			Page:             2,
			PageSize:         50,
			UserID:           "u1",
			IP:               "100.64.0.1",
			MAC:              "aa:bb:cc:dd:ee:ff",
			Name:             "n",
			Hostname:         "h",
			Kind:             "server",
			GroupIDs:         []string{"g1", "g2"},
			PeerIDs:          []string{"p1", "p2"},
			OS:               []string{"linux", "darwin"},
			SortBy:           []string{"name,desc", "last_seen"},
			Connected:        ptr(true),
			ApprovalRequired: ptr(false),
		})
		require.NoError(t, err)
	})
}

func TestV1Alpha1Peers_List_RepeatedKeyEncoding(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "group_ids=a&group_ids=b&sort_by=name%2Cdesc", r.URL.RawQuery)
			writeJSON(t, w, 200, apiv1alpha1.PeerBatch{})
		})
		_, err := c.V1Alpha1.Peers.List(context.Background(), &rest.V1Alpha1PeersListOptions{
			GroupIDs: []string{"a", "b"},
			SortBy:   []string{"name,desc"},
		})
		require.NoError(t, err)
	})
}

func TestV1Alpha1Peers_List_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		ret, err := c.V1Alpha1.Peers.List(context.Background(), nil)
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, "No", apiErr.Message)
		assert.Equal(t, 400, apiErr.StatusCode)
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Peers_Get_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "GET", r.Method)
			assert.Empty(t, r.URL.RawQuery)
			writeJSON(t, w, 200, testV1Alpha1Peer)
		})
		ret, err := c.V1Alpha1.Peers.Get(context.Background(), "Test")
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1Peer, *ret)
	})
}

func TestV1Alpha1Peers_Get_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers/Test", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 404, util.ErrorResponse{Message: "No", Code: 404})
		})
		ret, err := c.V1Alpha1.Peers.Get(context.Background(), "Test")
		require.Error(t, err)
		assert.True(t, rest.IsNotFound(err))
		assert.Equal(t, "No", err.Error())
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Peers_Update_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "PUT", r.Method)
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			var req apiv1alpha1.PeerRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, apiv1alpha1.PeerRequest{Name: "renamed", SshEnabled: true, ApprovalRequired: ptr(true)}, req)
			writeJSON(t, w, 200, testV1Alpha1Peer)
		})
		ret, err := c.V1Alpha1.Peers.Update(context.Background(), "Test", apiv1alpha1.PeerRequest{
			Name: "renamed", SshEnabled: true, ApprovalRequired: ptr(true),
		})
		require.NoError(t, err)
		assert.Equal(t, testV1Alpha1Peer, *ret)
	})
}

func TestV1Alpha1Peers_Update_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers/Test", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 400, util.ErrorResponse{Message: "No", Code: 400})
		})
		ret, err := c.V1Alpha1.Peers.Update(context.Background(), "Test", apiv1alpha1.PeerRequest{Name: "x"})
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 400, apiErr.StatusCode)
		assert.Nil(t, ret)
	})
}

func TestV1Alpha1Peers_Delete_200(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers/Test", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "DELETE", r.Method)
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			assert.Empty(t, body)
			writeJSON(t, w, 200, util.EmptyObject{})
		})
		require.NoError(t, c.V1Alpha1.Peers.Delete(context.Background(), "Test"))
	})
}

func TestV1Alpha1Peers_Delete_Err(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		mux.HandleFunc("/api/v1alpha1/peers/Test", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(t, w, 403, util.ErrorResponse{Message: "forbidden", Code: 403})
		})
		err := c.V1Alpha1.Peers.Delete(context.Background(), "Test")
		var apiErr *rest.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, 403, apiErr.StatusCode)
		assert.Equal(t, "forbidden", apiErr.Message)
	})
}

func TestV1Alpha1Peers_List_EmptyListValuesOmitted(t *testing.T) {
	withMockClient(func(c *rest.Client, mux *http.ServeMux) {
		var raw string
		mux.HandleFunc("/api/v1alpha1/peers", func(w http.ResponseWriter, r *http.Request) {
			raw = r.URL.RawQuery
			writeJSON(t, w, http.StatusOK, apiv1alpha1.PeerBatch{Peers: []apiv1alpha1.Peer{}})
		})
		_, err := c.V1Alpha1.Peers.List(context.Background(), &rest.V1Alpha1PeersListOptions{
			GroupIDs: []string{"", "g1"},
			SortBy:   []string{""},
		})
		require.NoError(t, err)
		assert.Equal(t, "group_ids=g1", raw, "empty list values must not be sent")
	})
}
