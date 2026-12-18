/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 * Copyright (C) 2026 NetBird GmbH. All Rights Reserved.
 *
 * Session handling adapted from wireguard-windows tunnel/firewall.
 */

package userfilter

//go:generate go run golang.org/x/sys/windows/mkwinsyscall -output zsyscall_windows.go syscall_windows.go

import (
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	permitWeight = 15
	blockWeight  = 10

	// fwpActrlMatchFilter is FWP_ACTRL_MATCH_FILTER: the access right an
	// ALE_USER_ID security descriptor grants to the accounts it matches.
	fwpActrlMatchFilter = 0x1
)

// filterLayers are the ALE layers that authorize a flow: outbound connects
// and inbound accepts, for both address families.
var filterLayers = [...]struct {
	key   windows.GUID
	label string
}{
	{cFWPM_LAYER_ALE_AUTH_CONNECT_V4, "connect IPv4"},
	{cFWPM_LAYER_ALE_AUTH_CONNECT_V6, "connect IPv6"},
	{cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "accept IPv4"},
	{cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "accept IPv6"},
}

// accountsDescriptor returns the self-relative security descriptor that
// ALE_USER_ID matches: the owner plus SYSTEM, LocalService and
// NetworkService. The owner must be a user account SID in canonical form:
// StringToSid also accepts SDDL aliases such as "WD" (Everyone), which would
// open the filter to every account.
func accountsDescriptor(ownerSID string) (*windows.SECURITY_DESCRIPTOR, error) {
	sid, err := windows.StringToSid(ownerSID)
	if err != nil {
		return nil, fmt.Errorf("parse owner sid: %w", err)
	}
	if !strings.EqualFold(sid.String(), ownerSID) || !isUserAccountSID(sid.String()) {
		return nil, fmt.Errorf("owner %q is not a user account SID", ownerSID)
	}
	sddl := fmt.Sprintf("O:SYD:(A;;%#x;;;SY)(A;;%#x;;;LS)(A;;%#x;;;NS)(A;;%#x;;;%s)",
		fwpActrlMatchFilter, fwpActrlMatchFilter, fwpActrlMatchFilter, fwpActrlMatchFilter, sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build security descriptor: %w", err)
	}
	return sd, nil
}

// userAccountSIDPrefixes are the authorities that issue user accounts: local
// and Active Directory accounts (S-1-5-21) and Microsoft Entra ID accounts
// (S-1-12-1). Groups and well-known principals use other prefixes.
var userAccountSIDPrefixes = []string{"S-1-5-21-", "S-1-12-1-"}

func isUserAccountSID(sid string) bool {
	for _, prefix := range userAccountSIDPrefixes {
		if len(sid) > len(prefix) && strings.EqualFold(sid[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

// install opens a dynamic WFP session holding the filters for luid and the
// given accounts. All filters are added in one transaction: on error nothing
// is installed and the session is closed.
func install(luid uint64, sd *windows.SECURITY_DESCRIPTOR) (uintptr, error) {
	session, err := openSession()
	if err != nil {
		return 0, err
	}
	if err := addFilters(session, luid, sd); err != nil {
		_ = fwpmEngineClose0(session)
		return 0, err
	}
	return session, nil
}

func addFilters(session uintptr, luid uint64, sd *windows.SECURITY_DESCRIPTOR) error {
	if err := fwpmTransactionBegin0(session, 0); err != nil {
		return wrapErr(err)
	}
	if err := addFiltersInTransaction(session, luid, sd); err != nil {
		_ = fwpmTransactionAbort0(session)
		return err
	}
	if err := fwpmTransactionCommit0(session); err != nil {
		return wrapErr(err)
	}
	return nil
}

func addFiltersInTransaction(session uintptr, luid uint64, sd *windows.SECURITY_DESCRIPTOR) error {
	provider, sublayer, err := registerBaseObjects(session)
	if err != nil {
		return fmt.Errorf("register base objects: %w", err)
	}

	// The conditions carry these as uintptr, which hides them from the
	// garbage collector: keep them on the heap and alive until the end.
	luidValue := new(uint64)
	*luidValue = luid
	sdBlob := &wtFwpByteBlob{size: sd.Length(), data: (*uint8)(unsafe.Pointer(sd))}
	defer runtime.KeepAlive(luidValue)
	defer runtime.KeepAlive(sdBlob)
	defer runtime.KeepAlive(sd)

	onInterface := wtFwpmFilterCondition0{
		fieldKey:  cFWPM_CONDITION_IP_LOCAL_INTERFACE,
		matchType: cFWP_MATCH_EQUAL,
		conditionValue: wtFwpConditionValue0{
			_type: cFWP_UINT64,
			value: uintptr(unsafe.Pointer(luidValue)),
		},
	}
	allowedAccount := wtFwpmFilterCondition0{
		fieldKey:  cFWPM_CONDITION_ALE_USER_ID,
		matchType: cFWP_MATCH_EQUAL,
		conditionValue: wtFwpConditionValue0{
			_type: cFWP_SECURITY_DESCRIPTOR_TYPE,
			value: uintptr(unsafe.Pointer(sdBlob)),
		},
	}
	permitConds := [2]wtFwpmFilterCondition0{onInterface, allowedAccount}
	blockConds := [1]wtFwpmFilterCondition0{onInterface}

	for _, layer := range filterLayers {
		permit := wtFwpmFilter0{
			providerKey:         &provider,
			layerKey:            layer.key,
			subLayerKey:         sublayer,
			weight:              filterWeight(permitWeight),
			numFilterConditions: uint32(len(permitConds)),
			filterCondition:     &permitConds[0],
			action:              wtFwpmAction0{_type: cFWP_ACTION_PERMIT},
		}
		if err := addFilter(session, &permit, "Permit allowed accounts on the NetBird interface ("+layer.label+")"); err != nil {
			return err
		}

		block := wtFwpmFilter0{
			providerKey:         &provider,
			layerKey:            layer.key,
			subLayerKey:         sublayer,
			weight:              filterWeight(blockWeight),
			numFilterConditions: uint32(len(blockConds)),
			filterCondition:     &blockConds[0],
			action:              wtFwpmAction0{_type: cFWP_ACTION_BLOCK},
		}
		if err := addFilter(session, &block, "Block other accounts on the NetBird interface ("+layer.label+")"); err != nil {
			return err
		}
	}
	return nil
}

func addFilter(session uintptr, filter *wtFwpmFilter0, name string) error {
	display, err := createWtFwpmDisplayData0(name, "")
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	filter.displayData = *display
	var id uint64
	if err := fwpmFilterAdd0(session, filter, 0, &id); err != nil {
		return fmt.Errorf("%s: %w", name, wrapErr(err))
	}
	return nil
}

// transactionWaitMSec bounds the wait for the filter engine lock, so a stuck
// transaction returns an error to the isolation loop instead of stalling it.
const transactionWaitMSec = 10000

func openSession() (uintptr, error) {
	display, err := createWtFwpmDisplayData0("NetBird account filter", "Restricts the NetBird interface to allowed accounts")
	if err != nil {
		return 0, err
	}
	session := wtFwpmSession0{
		displayData:          *display,
		flags:                cFWPM_SESSION_FLAG_DYNAMIC,
		txnWaitTimeoutInMSec: transactionWaitMSec,
	}
	var handle uintptr
	if err := fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &session, unsafe.Pointer(&handle)); err != nil {
		return 0, wrapErr(err)
	}
	return handle, nil
}

// registerBaseObjects adds a provider and a sublayer with random keys. The
// sublayer has the highest weight, and a block in it cannot be overridden by
// a permit in another sublayer.
func registerBaseObjects(session uintptr) (windows.GUID, windows.GUID, error) {
	provider, err := windows.GenerateGUID()
	if err != nil {
		return windows.GUID{}, windows.GUID{}, wrapErr(err)
	}
	sublayer, err := windows.GenerateGUID()
	if err != nil {
		return windows.GUID{}, windows.GUID{}, wrapErr(err)
	}

	display, err := createWtFwpmDisplayData0("NetBird account filter", "NetBird account filter provider")
	if err != nil {
		return windows.GUID{}, windows.GUID{}, err
	}
	p := wtFwpmProvider0{providerKey: provider, displayData: *display}
	if err := fwpmProviderAdd0(session, &p, 0); err != nil {
		return windows.GUID{}, windows.GUID{}, wrapErr(err)
	}

	subDisplay, err := createWtFwpmDisplayData0("NetBird account filter", "Permit and block filters")
	if err != nil {
		return windows.GUID{}, windows.GUID{}, err
	}
	s := wtFwpmSublayer0{
		subLayerKey: sublayer,
		displayData: *subDisplay,
		providerKey: &provider,
		weight:      ^uint16(0),
	}
	if err := fwpmSubLayerAdd0(session, &s, 0); err != nil {
		return windows.GUID{}, windows.GUID{}, wrapErr(err)
	}
	return provider, sublayer, nil
}
