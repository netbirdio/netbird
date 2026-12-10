//go:build windows

package ipcauth

import "testing"

// Only a daemon that could not have created the protected name may fall back to the
// plain one, and one that cannot tell who it runs as must not.
func TestMayCreateProtectedPipe(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1001"

	tests := []struct {
		name string
		self Identity
		want bool
	}{
		{name: "local system", self: Identity{known: true, SID: sidLocalSystem}, want: true},
		{name: "administrator", self: Identity{known: true, SID: user, Elevated: true, Groups: []string{sidAdministrators}}, want: true},
		{name: "ordinary user", self: Identity{known: true, SID: user}, want: false},
		{name: "local service", self: Identity{known: true, SID: sidLocalService}, want: false},
		{name: "network service", self: Identity{known: true, SID: sidNetworkService}, want: false},
		{name: "unknown identity", self: Identity{}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mayCreateProtectedPipe(tt.self); got != tt.want {
				t.Errorf("mayCreateProtectedPipe(%+v) = %v, want %v", tt.self, got, tt.want)
			}
		})
	}
}

// A pipe owned by a service account is not trusted: LocalService and NetworkService
// are shared by unrelated services, so owning the pipe proves nothing about the daemon.
func TestTrustedPipeOwner(t *testing.T) {
	const (
		self  = "S-1-5-21-1-2-3-1001"
		other = "S-1-5-21-1-2-3-1002"
	)

	tests := []struct {
		name  string
		self  Identity
		owner string
		want  bool
	}{
		{name: "local system", self: Identity{known: true, SID: self}, owner: sidLocalSystem, want: true},
		{name: "administrators", self: Identity{known: true, SID: self}, owner: sidAdministrators, want: true},
		{name: "self", self: Identity{known: true, SID: self}, owner: self, want: true},
		{name: "local service", self: Identity{known: true, SID: self}, owner: sidLocalService, want: false},
		{name: "network service", self: Identity{known: true, SID: self}, owner: sidNetworkService, want: false},
		{name: "other user", self: Identity{known: true, SID: self}, owner: other, want: false},
		{name: "self unknown", self: Identity{}, owner: self, want: false},
		{name: "self is local service", self: Identity{known: true, SID: sidLocalService}, owner: sidLocalService, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			asDaemon(t, tt.self)
			if got := trustedPipeOwner(tt.owner); got != tt.want {
				t.Errorf("trustedPipeOwner(%s) with self %+v = %v, want %v", tt.owner, tt.self, got, tt.want)
			}
		})
	}
}
