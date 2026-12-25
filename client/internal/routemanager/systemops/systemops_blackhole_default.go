//go:build !android && !ios && !openbsd

package systemops

import (
	nberrors "github.com/netbirdio/netbird/client/errors"
)

// addV6Blackhole routes the v6 split halves into the interface, where the
// tunnel drops them for lack of AllowedIPs.
func (r *SysOps) addV6Blackhole(nextHop Nexthop) error {
	return r.addV6SplitDefault(nextHop)
}

func (r *SysOps) removeV6Blackhole(nextHop Nexthop) error {
	return nberrors.FormatErrorOrNil(r.removeV6SplitDefault(nextHop))
}
