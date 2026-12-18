//go:build !android && !ios && !freebsd && !js

package main

import (
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/netbirdio/netbird/client/proto"
	"github.com/netbirdio/netbird/client/ui/authsession"
	"github.com/netbirdio/netbird/client/ui/services"
)

// onSystemEvent fires an OS notification for daemon SystemEvents that carry a
// user-facing message. Gated by the "Notifications" toggle; critical events bypass it.
func (t *Tray) onSystemEvent(ev *application.CustomEvent) {
	se, ok := ev.Data.(services.SystemEvent)
	if !ok {
		return
	}
	// config_changed carries no user-facing message, so handle it before the gate below.
	if se.Category == "system" && se.Metadata[proto.MetadataTypeKey] == proto.MetadataTypeConfigChanged {
		log.Infof("config_changed event received (source=%s); refreshing tray restrictions", se.Metadata[proto.MetadataSourceKey])
		go t.refreshRestrictions()
		go t.loadConfig()
		return
	}
	// Inbound-connection approval prompts open a dedicated dialog instead of a
	// toast. Handle before the message gate: the daemon auto-denies on its
	// deadline, so a missing WindowManager fails closed.
	if se.Category == "approval" {
		t.openApproval(se)
		return
	}
	se = t.withSessionKeys(se)
	if se.MessageKey == "" && se.UserMessage == "" {
		return
	}
	if shouldSkipSystemEvent(se) {
		return
	}

	critical := strings.EqualFold(se.Severity, services.SeverityCritical)
	if !t.isNotificationsEnabled() && !critical {
		return
	}

	body := t.localizedEventMessage(se)

	// The final session warning auto-opens the SessionExpiration dialog instead of
	// toasting: the dialog is the last-chance reminder and doubling up would be
	// noise. This routes on metadata rather than the message key because it is a
	// behavioural distinction, not a wording one.
	if se.Metadata[authsession.MetaWarning] == "true" {
		if se.Metadata[authsession.MetaFinal] == "true" {
			deadline, _ := authsession.ParseExpiresAt(se.Metadata[authsession.MetaExpiresAt])
			t.openSessionExpiration(deadline)
			return
		}
		t.notifySessionWarning(t.eventTitle(se), body)
		return
	}

	if id := se.Metadata["id"]; id != "" {
		body += fmt.Sprintf(" ID: %s", id)
	}
	id := notifyIDEvent + se.ID
	switch {
	case se.Metadata[proto.MetadataTypeKey] == proto.MetadataTypePolicyApplied:
		id = notifyIDMDMPolicy
	case se.Metadata[authsession.MetaDeadlineRejected] != "":
		// Replaces a session-expired toast still on screen, as both ask for a new sign-in.
		id = notifyIDSessionExpired
	}
	t.notify(t.eventTitle(se), body, id)
}

// openApproval opens the inbound-connection approval dialog from an APPROVAL
// SystemEvent. request_id is daemon-issued; without it the prompt can't be
// answered, so it's dropped and the daemon auto-denies on its deadline.
func (t *Tray) openApproval(se services.SystemEvent) {
	if t.svc.WindowManager == nil {
		return
	}
	requestID := se.Metadata["request_id"]
	if requestID == "" {
		log.Warnf("approval event missing request_id: %v", se.Metadata)
		return
	}
	t.svc.WindowManager.OpenApproval(services.ApprovalRequest{
		RequestID:  requestID,
		Kind:       se.Metadata["kind"],
		Initiator:  se.Metadata["initiator"],
		PeerName:   se.Metadata["peer_name"],
		SourceIP:   se.Metadata["source_ip"],
		Username:   se.Metadata["username"],
		PeerPubKey: se.Metadata["peer_pubkey"],
		ExpiresAt:  se.Metadata["expires_at"],
	})
}

// withSessionKeys completes the message of a session warning, a deadline
// rejection or an applied MDM policy. A daemon that predates messageKey sent
// only metadata, or only English text, and left the localization to the UI, so
// such an event is given its keys here instead of being dropped by the message
// gate or shown in English. For a warning that carries a deadline, the
// countdown is always formatted here in the active locale rather than taken
// from the daemon, which has no locale.
func (t *Tray) withSessionKeys(se services.SystemEvent) services.SystemEvent {
	if se.MessageKey == "" && se.Metadata[proto.MetadataTypeKey] == proto.MetadataTypePolicyApplied {
		se.MessageKey = string(proto.UserMsgMDMPolicyApplied)
		se.TitleKey = string(proto.TitleMDMPolicyApplied)
		return se
	}
	if se.MessageKey == "" && se.Metadata[authsession.MetaDeadlineRejected] != "" {
		se.MessageKey = string(proto.UserMsgSessionDeadlineReject)
		se.TitleKey = string(proto.TitleSessionDeadlineReject)
		return se
	}
	if se.Metadata[authsession.MetaWarning] != "true" {
		return se
	}
	if se.MessageKey == "" {
		se.MessageKey = string(proto.UserMsgSessionExpiresSoon)
		se.TitleKey = string(proto.TitleSessionWarning)
	}
	deadline, err := authsession.ParseExpiresAt(se.Metadata[authsession.MetaExpiresAt])
	if err != nil {
		return se
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		// A countdown the daemon computed would be stale by now.
		se.MessageKey = string(proto.UserMsgSessionExpiresSoon)
		se.MessageArgs = nil
		return se
	}
	se.MessageKey = string(proto.UserMsgSessionExpiresIn)
	se.MessageArgs = map[string]string{
		proto.ArgRemaining: t.formatSessionRemaining(remaining),
	}
	return se
}

// localizedEventMessage resolves the daemon's message key against the active
// locale. A key this build does not ship — a daemon newer than the UI — falls
// back to the daemon's own English rendering rather than showing a bare key.
func (t *Tray) localizedEventMessage(se services.SystemEvent) string {
	if body, ok := t.loc.Lookup(se.MessageKey, se.MessageArgs); ok {
		return body
	}
	if se.MessageKey != "" {
		log.Debugf("no translation for event message key %q, using the daemon's text", se.MessageKey)
	}
	return se.UserMessage
}

// eventTitle resolves the event's own title key, falling back to a title
// composed from severity and category, e.g. "Critical: DNS" in English. An enum
// value this build does not know falls back to the Info and System labels.
func (t *Tray) eventTitle(se services.SystemEvent) string {
	if title, ok := t.loc.Lookup(se.TitleKey, nil); ok {
		return title
	}
	severity, ok := t.loc.Lookup("event.severity."+strings.ToLower(se.Severity), nil)
	if !ok {
		severity = t.loc.T("event.severity.info")
	}
	category, ok := t.loc.Lookup("event.category."+strings.ToLower(se.Category), nil)
	if !ok {
		category = t.loc.T("event.category.system")
	}
	return t.loc.T("event.title", "severity", severity, "category", category)
}

// shouldSkipSystemEvent reports whether a daemon SystemEvent must not surface as
// a tray notification:
//   - update-available announcements (trayUpdater emits its own)
//   - install-progress signals (consumed by the install-progress window)
//   - the ::/0 partner of an exit-node default route (0.0.0.0/0 already toasted)
func shouldSkipSystemEvent(se services.SystemEvent) bool {
	if _, isUpdate := se.Metadata["new_version_available"]; isUpdate {
		return true
	}
	if _, isProgress := se.Metadata["progress_window"]; isProgress {
		return true
	}
	if se.Category == "network" && se.Metadata["network"] == "::/0" {
		return true
	}
	return false
}
