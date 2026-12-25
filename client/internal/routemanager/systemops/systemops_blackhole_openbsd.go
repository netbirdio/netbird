package systemops

import (
	"fmt"
	"net/netip"

	"github.com/hashicorp/go-multierror"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	nberrors "github.com/netbirdio/netbird/client/errors"
)

// addV6Blackhole drops the v6 split halves in the kernel via ::1 with
// RTF_BLACKHOLE. With the overlay v6 disabled the interface carries no v6
// address at all, not even a link-local, so there is nothing to route at and
// an interface route would leave v6 leaking around a v4 exit node.
func (r *SysOps) addV6Blackhole(Nexthop) error {
	if err := r.blackholeRoute(unix.RTM_ADD, splitDefaultv6_1); err != nil {
		return fmt.Errorf("add blackhole 1: %w", err)
	}
	if err := r.blackholeRoute(unix.RTM_ADD, splitDefaultv6_2); err != nil {
		if err2 := r.blackholeRoute(unix.RTM_DELETE, splitDefaultv6_1); err2 != nil {
			log.Warnf("Failed to rollback v6 blackhole: %s", err2)
		}
		return fmt.Errorf("add blackhole 2: %w", err)
	}
	return nil
}

func (r *SysOps) removeV6Blackhole(Nexthop) error {
	var result *multierror.Error
	if err := r.blackholeRoute(unix.RTM_DELETE, splitDefaultv6_1); err != nil {
		result = multierror.Append(result, err)
	}
	if err := r.blackholeRoute(unix.RTM_DELETE, splitDefaultv6_2); err != nil {
		result = multierror.Append(result, err)
	}
	return nberrors.FormatErrorOrNil(result)
}

func (r *SysOps) blackholeRoute(action int, prefix netip.Prefix) error {
	msg, err := r.buildRouteMessage(action, prefix, Nexthop{IP: netip.IPv6Loopback()})
	if err != nil {
		return fmt.Errorf("build route message: %w", err)
	}
	msg.Flags |= unix.RTF_BLACKHOLE

	if err := r.writeRouteMessage(msg, routeBudget); err != nil {
		return fmt.Errorf("write route message: %w", err)
	}
	return nil
}
