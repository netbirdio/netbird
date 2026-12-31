package peers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/api/v1alpha1/groups"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/apiv1alpha1"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

type Handler struct {
	accountManager       account.Manager
	permissionsManager   permissions.Manager
	networkMapController network_map.Controller
	peersManager         peers.Manager
}

// NewHandler creates a new peers Handler
func NewHandler(accountManager account.Manager, peerManager peers.Manager, networkMapController network_map.Controller, permissionsManager permissions.Manager) *Handler {
	return &Handler{
		accountManager:       accountManager,
		peersManager:         peerManager,
		networkMapController: networkMapController,
		permissionsManager:   permissionsManager,
	}
}

func (h *Handler) WithEndpointsForRouter(router *mux.Router) *mux.Router {
	router.HandleFunc("/peers", h.permissionsManager.WithPermission(modules.Peers, operations.Read, h.GetAllPeers, h.getOwnPeers)).Methods("GET", "OPTIONS")
	router.HandleFunc("/peers/{peerId}", h.permissionsManager.WithPermission(modules.Peers, operations.Read, h.GetPeer, h.getOwnPeer)).Methods("GET", "OPTIONS")
	router.HandleFunc("/peers/{peerId}", h.permissionsManager.WithPermission(modules.Peers, operations.Update, h.UpdatePeer)).Methods("PUT", "OPTIONS")
	router.HandleFunc("/peers/{peerId}", h.permissionsManager.WithPermission(modules.Peers, operations.Delete, h.DeletePeer)).Methods("DELETE", "OPTIONS")
	return router
}

// GetPeer handles GET request for a single peer
func (h *Handler) GetPeer(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	peer, ok := h.peerFromRequest(w, r, userAuth)
	if !ok {
		return
	}

	h.writePeer(w, r, userAuth, peer)
}

func (h *Handler) getOwnPeer(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
	peer, ok := h.peerFromRequest(w, r, userAuth)
	if !ok {
		return true
	}

	if peer.UserID != userAuth.UserId {
		util.WriteError(r.Context(), status.Errorf(status.NotFound, "peer not found"), w)
		return true
	}

	h.writePeer(w, r, userAuth, peer)
	return true
}

func (h *Handler) peerFromRequest(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) (*nbpeer.Peer, bool) {
	peerID, ok := peerIDFromRequest(w, r)
	if !ok {
		return nil, false
	}

	peer, err := h.accountManager.GetPeer(r.Context(), userAuth.AccountId, peerID, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return nil, false
	}

	return peer, true
}

func peerIDFromRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	peerID := mux.Vars(r)["peerId"]
	if len(peerID) == 0 {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "invalid peer ID"), w)
		return "", false
	}
	return peerID, true
}

func (h *Handler) writePeer(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth, peer *nbpeer.Peer) {
	ctx := r.Context()
	accountID := userAuth.AccountId

	if peer.ProxyMeta.Embedded {
		util.WriteError(ctx, status.Errorf(status.InvalidArgument, "not allowed to read peer"), w)
		return
	}

	settings, err := h.accountManager.GetAccountSettings(ctx, accountID, activity.SystemInitiator)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}

	dnsDomain := h.networkMapController.GetDNSDomain(settings)

	grps, _ := h.accountManager.GetPeerGroups(ctx, accountID, peer.ID)
	grpsInfoMap := groups.ToGroupsInfoMap(grps, 0)

	validPeers, invalidPeers, err := h.accountManager.GetValidatedPeers(ctx, accountID)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to list approved peers: %v", err)
		util.WriteError(ctx, fmt.Errorf("internal error"), w)
		return
	}

	_, valid := validPeers[peer.ID]
	reason := invalidPeers[peer.ID]

	util.WriteJSONObject(ctx, w, toSinglePeerResponse(peer, grpsInfoMap[peer.ID], dnsDomain, valid, reason))
}

// UpdatePeer handles PUT request to update a peer
func (h *Handler) UpdatePeer(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	peerID, ok := peerIDFromRequest(w, r)
	if !ok {
		return
	}

	ctx := r.Context()
	accountID, userID := userAuth.AccountId, userAuth.UserId

	req := &apiv1alpha1.PeerRequest{}
	err := json.NewDecoder(r.Body).Decode(req)
	if err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	update := &nbpeer.Peer{
		ID:                          peerID,
		SSHEnabled:                  req.SshEnabled,
		Name:                        req.Name,
		LoginExpirationEnabled:      req.LoginExpirationEnabled,
		InactivityExpirationEnabled: req.InactivityExpirationEnabled,
	}

	if req.ApprovalRequired != nil {
		// todo: looks like that we reset all status property, is it right?
		update.Status = &nbpeer.PeerStatus{
			RequiresApproval: *req.ApprovalRequired,
		}
	}

	if req.Ip != nil {
		addr, err := netip.ParseAddr(*req.Ip)
		if err != nil {
			util.WriteError(ctx, status.Errorf(status.InvalidArgument, "invalid IP address %s: %v", *req.Ip, err), w)
			return
		}

		if err = h.accountManager.UpdatePeerIP(ctx, accountID, userID, peerID, addr); err != nil {
			util.WriteError(ctx, err, w)
			return
		}
	}

	if req.Ipv6 != nil {
		v6Addr, err := parseIPv6(req.Ipv6)
		if err != nil {
			util.WriteError(ctx, status.Errorf(status.InvalidArgument, "%v", err), w)
			return
		}
		if err = h.accountManager.UpdatePeerIPv6(ctx, accountID, userID, peerID, v6Addr); err != nil {
			util.WriteError(ctx, err, w)
			return
		}
	}

	peer, err := h.accountManager.UpdatePeer(ctx, accountID, userID, update)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}

	settings, err := h.accountManager.GetAccountSettings(ctx, accountID, activity.SystemInitiator)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}
	dnsDomain := h.networkMapController.GetDNSDomain(settings)

	peerGroups, err := h.accountManager.GetPeerGroups(ctx, accountID, peer.ID)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}

	grpsInfoMap := groups.ToGroupsInfoMap(peerGroups, 0)

	validPeers, invalidPeers, err := h.accountManager.GetValidatedPeers(ctx, accountID)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to get validated peers: %v", err)
		util.WriteError(ctx, fmt.Errorf("internal error"), w)
		return
	}

	_, valid := validPeers[peer.ID]
	reason := invalidPeers[peer.ID]

	util.WriteJSONObject(r.Context(), w, toSinglePeerResponse(peer, grpsInfoMap[peerID], dnsDomain, valid, reason))
}

// DeletePeer handles DELETE request to delete a peer
func (h *Handler) DeletePeer(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	peerID, ok := peerIDFromRequest(w, r)
	if !ok {
		return
	}

	ctx := r.Context()
	err := h.accountManager.DeletePeer(ctx, userAuth.AccountId, peerID, userAuth.UserId)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to delete peer: %v", err)
		util.WriteError(ctx, err, w)
		return
	}
	util.WriteJSONObject(ctx, w, util.EmptyObject{})
}

// GetAllPeers returns a list of all peers associated with a provided account
func (h *Handler) GetAllPeers(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) {
	h.listPeers(w, r, userAuth, false)
}

func (h *Handler) getOwnPeers(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth) bool {
	h.listPeers(w, r, userAuth, true)
	return true
}

// listPeers writes a page of the account's peers, or with ownOnly only of the peers
// the user owns, which is empty when the account blocks restrictable users from viewing peers.
func (h *Handler) listPeers(w http.ResponseWriter, r *http.Request, userAuth *auth.UserAuth, ownOnly bool) {
	pagination, err := paginationFromQuery(r.URL.Query())
	if err != nil {
		log.WithContext(r.Context()).Errorf("error parsing query: %v", err)
		util.WriteError(r.Context(), &status.Error{ErrorType: status.InvalidArgument, Message: err.Error()}, w)
		return
	}

	filters, err := filtersFromQuery(r.URL.Query())
	if err != nil {
		log.WithContext(r.Context()).Errorf("error parsing query: %v", err)
		util.WriteError(r.Context(), &status.Error{ErrorType: status.InvalidArgument, Message: err.Error()}, w)
		return
	}

	sorting, err := sortingOrderFromQuery(r.URL.Query())
	if err != nil {
		log.WithContext(r.Context()).Errorf("error parsing query: %v", err)
		util.WriteError(r.Context(), &status.Error{ErrorType: status.InvalidArgument, Message: err.Error()}, w)
		return
	}

	accountID, userID := userAuth.AccountId, userAuth.UserId

	settings, err := h.accountManager.GetAccountSettings(r.Context(), accountID, activity.SystemInitiator)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	if ownOnly {
		user, err := h.accountManager.GetUserByID(r.Context(), userID)
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		if user.IsRestrictable() && settings.RegularUsersViewBlocked {
			util.WriteJSONObject(r.Context(), w, apiv1alpha1.PeerBatch{Peers: []apiv1alpha1.Peer{}, Page: pagination.Page, PageSize: pagination.PageSize})
			return
		}
		filters.UserId = userID
	}

	peers, peerCount, err := h.peersManager.GetPeersPaginated(r.Context(), accountID, userID, pagination, filters, sorting)
	if err != nil {
		log.WithContext(r.Context()).Errorf("error getting peers: %v", err)
		util.WriteError(r.Context(), err, w)
		return
	}

	dnsDomain := h.networkMapController.GetDNSDomain(settings)

	var grps []*types.Group
	if groupsCtx, err := permissions.Require(r.Context(), h.permissionsManager, accountID, userID, modules.Groups, operations.Read); err == nil {
		grps, _ = h.accountManager.GetAllGroups(groupsCtx, accountID, userID)
	}

	grpsInfoMap := groups.ToGroupsInfoMap(grps, len(peers))
	validPeers, invalidPeers, err := h.accountManager.GetValidatedPeers(r.Context(), accountID)
	if err != nil {
		log.WithContext(r.Context()).Errorf("failed to get validated peers: %v", err)
		util.WriteError(r.Context(), fmt.Errorf("internal error"), w)
		return
	}

	respBody := apiv1alpha1.PeerBatch{Peers: make([]apiv1alpha1.Peer, 0, len(peers))}
	for _, peer := range peers {
		_, valid := validPeers[peer.ID]
		reason := invalidPeers[peer.ID]

		respBody.Peers = append(respBody.Peers, *toSinglePeerResponse(peer, grpsInfoMap[peer.ID], dnsDomain, valid, reason))
	}
	respBody.Page = pagination.Page
	respBody.PageSize = pagination.PageSize
	respBody.PeerCount = peerCount

	util.WriteJSONObject(r.Context(), w, respBody)
}

func filtersFromQuery(v url.Values) (store.PeerFilters, error) {
	connected, err := parseBool(v.Get("connected"))
	if err != nil {
		return store.PeerFilters{}, err
	}

	approvalRequired, err := parseBool(v.Get("approval_required"))
	if err != nil {
		return store.PeerFilters{}, err
	}

	var isServer *bool
	if v.Get("kind") != "" {
		isServer = new(v.Get("kind") == "server")
		if *isServer && v.Get("user_id") != "" {
			return store.PeerFilters{}, fmt.Errorf("incompatible filters: kind == server and a non-empty user_id")
		}
	}
	return store.PeerFilters{
		UserId:           v.Get("user_id"),
		GroupIds:         v["group_ids"],
		Connected:        connected,
		ApprovalRequired: approvalRequired,
		Os:               v["os"],
		IP:               v.Get("ip"),
		MAC:              v.Get("mac"),
		Name:             v.Get("name"),
		Hostname:         v.Get("hostname"),
		IsServer:         isServer,
		PeersIds:         v["peer_ids"],
	}, nil
}

func parseBool(maybeBool string) (*bool, error) {
	if maybeBool == "" {
		return nil, nil //nolint:nilnil
	}

	parsed, err := strconv.ParseBool(maybeBool)
	if err != nil {
		return nil, err
	}

	return new(parsed), nil
}

func paginationFromQuery(v url.Values) (store.PaginationState, error) {
	page, err := strconv.Atoi(v.Get("page"))
	if err != nil {
		return store.PaginationState{}, err
	}

	pageSize, err := strconv.Atoi(v.Get("page_size"))
	if err != nil {
		return store.PaginationState{}, err
	}

	return store.PaginationState{
		Page:     page,
		PageSize: pageSize,
	}, nil
}

func sortingOrderFromQuery(v url.Values) (store.PeerSorting, error) {
	toret := store.PeerSorting{}
	sortby, ok := v["sort_by"]
	if !ok {
		return toret, nil
	}

	for i := 0; i < len(sortby); {
		// ascending sorting order by default
		sortkey := store.PeerSortingKey{Order: store.AscOrderBy}
		field, order := parseFieldAndOrder(sortby[i])

		switch field {
		case "name":
			sortkey.Field = store.PeerSortByName
		case "last_seen":
			sortkey.Field = store.PeerSortByLastSeen
		case "version":
			sortkey.Field = store.PeerSortByVersion
		default:
			return toret, fmt.Errorf("unable to parse sorting order '%s'", sortby)
		}

		switch order {
		case "asc", "":
			// nop, already set
		case "desc":
			sortkey.Order = store.DescOrderBy
		default:
			return store.PeerSorting{}, fmt.Errorf("unable to parse sorting order '%s'", sortby)
		}

		toret.Fields = append(toret.Fields, sortkey)
		i++
	}

	return toret, nil
}

func parseFieldAndOrder(fieldOrder string) (string, string) {
	maybeFieldAndOrder := strings.SplitN(fieldOrder, ",", 2)
	if len(maybeFieldAndOrder) == 2 {
		return strings.TrimSpace(maybeFieldAndOrder[0]), strings.TrimSpace(maybeFieldAndOrder[1])
	}
	return strings.TrimSpace(maybeFieldAndOrder[0]), ""
}

func parseIPv6(s *string) (netip.Addr, error) {
	if s == nil {
		return netip.Addr{}, fmt.Errorf("IPv6 address is nil")
	}
	addr, err := netip.ParseAddr(*s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IPv6 address %s: %w", *s, err)
	}
	addr = addr.Unmap()
	if !addr.Is6() {
		return netip.Addr{}, fmt.Errorf("address %s is not IPv6", *s)
	}
	return addr, nil
}

func toSinglePeerResponse(peer *nbpeer.Peer, groupsInfo []apiv1alpha1.GroupMinimum, dnsDomain string, approved bool, reason string) *apiv1alpha1.Peer {
	osVersion := peer.Meta.OSVersion
	if osVersion == "" {
		osVersion = peer.Meta.Core
	}

	apiPeer := &apiv1alpha1.Peer{
		PeerMinimum: apiv1alpha1.PeerMinimum{
			Id:   peer.ID,
			Name: peer.Name,
		},
		CreatedAt:                   peer.CreatedAt,
		Ip:                          peer.IP.String(),
		Ipv6:                        peerIPv6String(peer),
		ConnectionIp:                peer.Location.ConnectionIP.String(),
		Connected:                   peer.Status.Connected,
		LastSeen:                    peer.Status.LastSeen,
		Os:                          fmt.Sprintf("%s %s", peer.Meta.OS, osVersion),
		KernelVersion:               peer.Meta.KernelVersion,
		GeonameId:                   int(peer.Location.GeoNameID),
		Version:                     peer.Meta.WtVersion,
		Groups:                      groupsInfo,
		SshEnabled:                  peer.SSHEnabled,
		Hostname:                    peer.Meta.Hostname,
		UserId:                      peer.UserID,
		UiVersion:                   peer.Meta.UIVersion,
		DnsLabel:                    fqdn(peer, dnsDomain),
		ExtraDnsLabels:              fqdnList(peer.ExtraDNSLabels, dnsDomain),
		LoginExpirationEnabled:      peer.LoginExpirationEnabled,
		LastLogin:                   peer.GetLastLogin(),
		LoginExpired:                peer.Status.LoginExpired,
		ApprovalRequired:            !approved,
		CountryCode:                 apiv1alpha1.CountryCode(peer.Location.CountryCode),
		CityName:                    apiv1alpha1.CityName(peer.Location.CityName),
		SerialNumber:                peer.Meta.SystemSerialNumber,
		InactivityExpirationEnabled: peer.InactivityExpirationEnabled,
		Ephemeral:                   peer.Ephemeral,
		LocalFlags: &apiv1alpha1.PeerLocalFlags{
			BlockInbound:          &peer.Meta.Flags.BlockInbound,
			BlockLanAccess:        &peer.Meta.Flags.BlockLANAccess,
			DisableClientRoutes:   &peer.Meta.Flags.DisableClientRoutes,
			DisableDns:            &peer.Meta.Flags.DisableDNS,
			DisableFirewall:       &peer.Meta.Flags.DisableFirewall,
			DisableServerRoutes:   &peer.Meta.Flags.DisableServerRoutes,
			LazyConnectionEnabled: &peer.Meta.Flags.LazyConnectionEnabled,
			RosenpassEnabled:      &peer.Meta.Flags.RosenpassEnabled,
			RosenpassPermissive:   &peer.Meta.Flags.RosenpassPermissive,
			ServerSshAllowed:      &peer.Meta.Flags.ServerSSHAllowed,
			RemoteJobsAllowed:     &peer.Meta.Flags.RemoteJobsAllowed,
		},
	}

	if !approved {
		apiPeer.DisapprovalReason = &reason
	}

	return apiPeer
}

func fqdn(peer *nbpeer.Peer, dnsDomain string) string {
	fqdn := peer.FQDN(dnsDomain)
	if fqdn == "" {
		return peer.DNSLabel
	} else {
		return fqdn
	}
}
func fqdnList(extraLabels []string, dnsDomain string) []string {
	fqdnList := make([]string, 0, len(extraLabels))
	for _, label := range extraLabels {
		fqdn := fmt.Sprintf("%s.%s", label, dnsDomain)
		fqdnList = append(fqdnList, fqdn)
	}
	return fqdnList
}

func peerIPv6String(peer *nbpeer.Peer) *string {
	if !peer.IPv6.IsValid() {
		return nil
	}
	s := peer.IPv6.String()
	return &s
}
