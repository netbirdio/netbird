package systemops

import (
	"fmt"

	"github.com/hashicorp/go-multierror"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	nberrors "github.com/netbirdio/netbird/client/errors"
)

// Same rationale as the other non-darwin BSDs: no IP_BOUND_IF + scoped
// default model, so advanced routing always falls through to the ref-counter
// exclusion-route path.
func (r *SysOps) setupAdvancedRouting() error   { return nil }
func (r *SysOps) cleanupAdvancedRouting() error { return nil }

// flushPlatformExtras removes residual v6 blackhole halves from a crashed
// session. The generic flush only handles single-IP exclusion routes, and a
// stale blackhole would drop all v6 once the overlay runs with v6 again. Only
// routes carrying both the proto tag and the blackhole flag are touched.
func (r *SysOps) flushPlatformExtras() error {
	rib, err := retryFetchRIB()
	if err != nil {
		return fmt.Errorf("fetch routing table: %w", err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return fmt.Errorf("parse routing table: %w", err)
	}

	var merr *multierror.Error
	for _, msg := range msgs {
		rtMsg, ok := msg.(*route.RouteMessage)
		if !ok || rtMsg.Flags&routeProtoFlag == 0 || rtMsg.Flags&unix.RTF_BLACKHOLE == 0 {
			continue
		}
		routeInfo, err := MsgToRoute(rtMsg)
		if err != nil {
			log.Debugf("Skipping blackhole flush: %v", err)
			continue
		}
		if !routeInfo.Dst.IsValid() {
			continue
		}
		if routeInfo.Dst != splitDefaultv6_1 && routeInfo.Dst != splitDefaultv6_2 {
			continue
		}
		if err := r.blackholeRoute(unix.RTM_DELETE, routeInfo.Dst); err != nil {
			merr = multierror.Append(merr, fmt.Errorf("flush blackhole %s: %w", routeInfo.Dst, err))
			continue
		}
		log.Infof("Flushed residual v6 blackhole %s from previous session", routeInfo.Dst)
	}
	return nberrors.FormatErrorOrNil(merr)
}
