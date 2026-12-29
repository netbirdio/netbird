package ipcauth

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// PeerIdentity reads the kernel-authenticated identity of the process on the
// other end of a Unix socket via getpeereid(3), which records the peer's
// effective uid and gid at connect() time.
func PeerIdentity(conn net.Conn) (Identity, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return Identity{}, fmt.Errorf("connection is not a unix socket: %T", conn)
	}

	raw, err := uc.SyscallConn()
	if err != nil {
		return Identity{}, fmt.Errorf("raw conn: %w", err)
	}

	var uid, gid uint32
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		credErr = getpeereid(int(fd), &uid, &gid)
	}); err != nil {
		return Identity{}, fmt.Errorf("control raw conn: %w", err)
	}
	if credErr != nil {
		return Identity{}, fmt.Errorf("read peer credentials: %w", credErr)
	}

	return Identity{UID: uid, GID: gid, known: true}, nil
}

// x/sys/unix wraps no peer-credential call for OpenBSD, and OpenBSD forbids
// raw syscalls from anything but libc, so getpeereid is reached the way x/sys
// reaches libc: a dynamic import jumped to through a trampoline (defined in
// peercred_openbsd.s), dispatched by the runtime's libc call path.
//
//go:linkname syscallSyscall syscall.syscall
func syscallSyscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)

//go:cgo_import_dynamic libc_getpeereid getpeereid "libc.so"

var libc_getpeereid_trampoline_addr uintptr

func getpeereid(fd int, uid, gid *uint32) error {
	_, _, errno := syscallSyscall(libc_getpeereid_trampoline_addr, uintptr(fd), uintptr(unsafe.Pointer(uid)), uintptr(unsafe.Pointer(gid)))
	if errno != 0 {
		return errno
	}
	return nil
}
