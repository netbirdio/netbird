//go:build unix

package server

import (
	"errors"
	"fmt"
	"os/user"
	"strconv"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/getent"
)

// resolveGroupNames resolves group IDs to names through the NSS-aware lookup, which also covers
// groups that a statically linked build cannot see in /etc/group. An ID without a group entry
// has no name and is returned in unnamed instead. Any other failure is returned as an error,
// so that a decision is never taken on a group list that may be incomplete.
func resolveGroupNames(ids []string) (names, unnamed []string, err error) {
	names = make([]string, 0, len(ids))
	for _, id := range ids {
		g, err := getent.LookupGroupID(id)
		if err != nil {
			var unknown user.UnknownGroupIdError
			if errors.As(err, &unknown) {
				unnamed = append(unnamed, id)
				continue
			}
			return nil, nil, fmt.Errorf("resolve group %s: %w", id, err)
		}
		names = append(names, g.Name)
	}
	return names, unnamed, nil
}

// groupNames resolves numeric group IDs to names, leaving out IDs without a group entry, see
// resolveGroupNames.
func groupNames(gids []uint32) ([]string, error) {
	ids := make([]string, len(gids))
	for i, gid := range gids {
		ids[i] = strconv.FormatUint(uint64(gid), 10)
	}

	names, unnamed, err := resolveGroupNames(ids)
	if err != nil {
		return nil, err
	}
	if len(unnamed) > 0 {
		log.Debugf("groups %v have no name, leaving them out", unnamed)
	}
	return names, nil
}
