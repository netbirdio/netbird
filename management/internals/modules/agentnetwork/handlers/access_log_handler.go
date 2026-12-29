package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/agentnetwork/types"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
)

// addAccessLogEndpoints registers the read-only, server-side-filtered
// agent-network access-log listing and the aggregated usage overview. Callers
// without the account-wide read grant get their own rows instead of a denial.
func (h *handler) addAccessLogEndpoints(router *mux.Router) {
	router.HandleFunc("/agent-network/access-logs", h.permissionsManager.WithPermission(modules.AgentNetworkLogs, operations.Read, h.listAccessLogs, h.listOwnAccessLogs)).Methods("GET", "OPTIONS")
	router.HandleFunc("/agent-network/access-log-sessions", h.permissionsManager.WithPermission(modules.AgentNetworkLogs, operations.Read, h.listAccessLogSessions, h.listOwnAccessLogSessions)).Methods("GET", "OPTIONS")
	router.HandleFunc("/agent-network/usage/overview", h.permissionsManager.WithPermission(modules.AgentNetworkUsage, operations.Read, h.getUsageOverview, h.getOwnUsageOverview)).Methods("GET", "OPTIONS")
}

type usageOverviewFunc func(ctx context.Context, accountID, userID string, filter types.AgentNetworkAccessLogFilter, granularity types.UsageGranularity) ([]*types.AgentNetworkUsageBucket, error)

type accessLogsFunc func(ctx context.Context, accountID, userID string, filter types.AgentNetworkAccessLogFilter) ([]*types.AgentNetworkAccessLog, int64, error)

type accessLogSessionsFunc func(ctx context.Context, accountID, userID string, filter types.AgentNetworkAccessLogFilter) ([]*types.AgentNetworkAccessLogSession, int64, error)

func (h *handler) getUsageOverview(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	writeUsageOverview(w, r, userAuth, h.manager.GetUsageOverview)
}

func (h *handler) getOwnUsageOverview(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
	writeUsageOverview(w, r, userAuth, h.manager.GetCallerUsageOverview)
	return true
}

func writeUsageOverview(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth, overview usageOverviewFunc) {
	// Reuse the access-log filter for the shared date/user/group/provider/model
	// params; pagination/sort/search are irrelevant for an aggregate.
	var filter types.AgentNetworkAccessLogFilter
	if err := filter.ParseFromRequest(r); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	// Bound the aggregation window so an unbounded or over-wide query can't load
	// an account's entire usage history into memory.
	filter.ApplyUsageOverviewBounds(time.Now())
	granularity := types.ParseUsageGranularity(r.URL.Query().Get("granularity"))

	buckets, err := overview(r.Context(), userAuth.AccountId, userAuth.UserId, filter, granularity)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	out := make([]api.AgentNetworkUsageBucket, 0, len(buckets))
	for _, b := range buckets {
		out = append(out, b.ToAPIResponse())
	}
	util.WriteJSONObject(r.Context(), w, out)
}

func (h *handler) listAccessLogs(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	writeAccessLogs(w, r, userAuth, h.manager.ListAccessLogs)
}

func (h *handler) listOwnAccessLogs(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
	writeAccessLogs(w, r, userAuth, h.manager.ListCallerAccessLogs)
	return true
}

func writeAccessLogs(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth, list accessLogsFunc) {
	var filter types.AgentNetworkAccessLogFilter
	if err := filter.ParseFromRequest(r); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	rows, total, err := list(r.Context(), userAuth.AccountId, userAuth.UserId, filter)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	data := make([]api.AgentNetworkAccessLog, 0, len(rows))
	for _, row := range rows {
		data = append(data, row.ToAPIResponse())
	}

	pageSize := filter.GetLimit()
	totalPages := 0
	if pageSize > 0 {
		totalPages = int((total + int64(pageSize) - 1) / int64(pageSize))
	}

	util.WriteJSONObject(r.Context(), w, api.AgentNetworkAccessLogsResponse{
		Data:         data,
		Page:         filter.Page,
		PageSize:     pageSize,
		TotalRecords: int(total),
		TotalPages:   totalPages,
	})
}

// listAccessLogSessions returns the access logs grouped by session: the page
// unit is a session (total counts sessions), each carrying an aggregate summary
// and its ordered entries. Accepts the same filters as listAccessLogs.
func (h *handler) listAccessLogSessions(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	writeAccessLogSessions(w, r, userAuth, h.manager.ListAccessLogSessions)
}

func (h *handler) listOwnAccessLogSessions(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
	writeAccessLogSessions(w, r, userAuth, h.manager.ListCallerAccessLogSessions)
	return true
}

func writeAccessLogSessions(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth, list accessLogSessionsFunc) {
	var filter types.AgentNetworkAccessLogFilter
	if err := filter.ParseFromRequest(r); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	sessions, total, err := list(r.Context(), userAuth.AccountId, userAuth.UserId, filter)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	data := make([]api.AgentNetworkAccessLogSession, 0, len(sessions))
	for _, sess := range sessions {
		data = append(data, sess.ToAPIResponse())
	}

	pageSize := filter.GetLimit()
	totalPages := 0
	if pageSize > 0 {
		totalPages = int((total + int64(pageSize) - 1) / int64(pageSize))
	}

	util.WriteJSONObject(r.Context(), w, api.AgentNetworkAccessLogSessionsResponse{
		Data:         data,
		Page:         filter.Page,
		PageSize:     pageSize,
		TotalRecords: int(total),
		TotalPages:   totalPages,
	})
}
