package users

import (
	"github.com/netbirdio/netbird/management/internals/modules/permissions/roles"
	"github.com/netbirdio/netbird/management/server/types"
)

// Wrapped UserInfo with Role Permissions
type UserInfoWithPermissions struct {
	*types.UserInfo

	Permissions roles.Permissions
	Restricted  bool
	// SecurityKeysSelfManaged reports whether the security keys the user registers for
	// themselves are approved right away and the user may remove their own keys.
	SecurityKeysSelfManaged bool
}
