//go:build (darwin && !ios) || (linux && !android)

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/netbirdio/netbird/client/configs"
)

// agentTokenStdinFlag tells the agent to read its token from stdin instead of
// the environment. Must match the flag cmd.vncAgentCmd registers. The agent
// runs as the console user, and the environment it was started with stays
// readable by that user's other processes for the agent's whole life (macOS
// KERN_PROCARGS2 keeps the original strings even after unsetenv): holding the
// token lets a process drive the agent directly, past the daemon's gates and
// with the agent's Screen Recording grant.
const agentTokenStdinFlag = "--token-stdin" // #nosec G101 -- flag name, not a credential

// agentSocketName is the file name inside the per-uid socket directory
// the agent binds. The directory itself is created and chowned by the
// daemon (see prepareAgentSocketDir) so a non-root local user cannot
// pre-create or symlink the path before the agent listens.
const agentSocketName = "agent.sock"

// prepareAgentSocketDir creates a per-uid subdirectory under the netbird
// runtime directory where the agent will bind its Unix socket. The leaf is
// owned by uid with mode 0700, so only the target user and root can write
// there. The parent is created root-owned with mode 0755 if missing.
// Symlinks at the per-uid level are refused (replaced with a fresh
// directory) so a low-priv user cannot redirect the chown that follows.
func prepareAgentSocketDir(uid uint32) (string, error) {
	parent := configs.RuntimeDir
	if err := ensureAgentSocketParent(parent); err != nil {
		return "", err
	}
	subdir := fmt.Sprintf("%s/vnc-%d", parent, uid)
	if err := purgeStaleAgentSubdir(subdir, uid); err != nil {
		return "", err
	}
	if err := os.Mkdir(subdir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("mkdir %s: %w", subdir, err)
	}

	// A sticky world-writable parent is accepted, and the sticky bit only stops
	// another user replacing an entry — it does not stop them creating one. So
	// between the purge above and this Mkdir they can put a symlink at
	// vnc-<uid>, and Mkdir then returns EEXIST over it. Applying the mode and
	// owner by path from here would follow that symlink and chown whatever it
	// points at to them; going through an O_NOFOLLOW descriptor refuses the
	// symlink outright and pins the rest to the directory actually opened.
	f, err := os.OpenFile(subdir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return "", fmt.Errorf("open agent socket dir %s: %w", subdir, err)
	}
	defer f.Close()

	if err := f.Chmod(0o700); err != nil {
		return "", fmt.Errorf("chmod %s: %w", subdir, err)
	}
	if err := f.Chown(int(uid), -1); err != nil {
		return "", fmt.Errorf("chown %s -> uid %d: %w", subdir, uid, err)
	}
	return subdir, nil
}

// ensureAgentSocketParent verifies the runtime parent dir exists, is not a
// symlink, and is owned by root.
func ensureAgentSocketParent(parent string) error {
	if parent == "" {
		return fmt.Errorf("no runtime directory configured for this platform")
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", parent, err)
	}
	info, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("lstat %s: %w", parent, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", parent)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return fmt.Errorf("%s not owned by root (uid=%d)", parent, st.Uid)
	}
	if writableByOthers(info.Mode()) {
		return fmt.Errorf("%s is writable beyond its owner (mode %#o) and not sticky", parent, info.Mode().Perm())
	}
	return nil
}

// writableByOthers reports whether mode lets anyone but the owner create
// entries in a directory.
//
// Root ownership alone is not enough for the agent's runtime parent: a
// root-owned directory that group or other may write to lets an unprivileged
// process create vnc-<uid> in the window between the stale-subdir check and the
// Mkdir that follows, and the daemon would then hand its per-spawn token to
// whatever is listening there. The sticky bit closes that, since only an
// entry's owner may replace it, so a /tmp-style parent stays acceptable.
func writableByOthers(mode os.FileMode) bool {
	const groupOtherWrite = 0o022
	return mode.Perm()&groupOtherWrite != 0 && mode&os.ModeSticky == 0
}

// purgeStaleAgentSubdir removes a leftover subdir unless it is a real dir
// owned by uid with mode 0700. Lstat (not Stat) so a symlink is detected.
func purgeStaleAgentSubdir(subdir string, uid uint32) error {
	info, err := os.Lstat(subdir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat %s: %w", subdir, err)
	}
	if agentSubdirOK(info, uid) {
		return nil
	}
	if err := os.RemoveAll(subdir); err != nil {
		return fmt.Errorf("remove stale %s: %w", subdir, err)
	}
	return nil
}

func agentSubdirOK(info os.FileInfo, uid uint32) bool {
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return st.Uid == uid && info.Mode().Perm() == 0o700
}

// waitForAgent dials the agent's Unix socket until it answers. Used to
// gate proxy attempts until the spawned process has finished its Start.
func waitForAgent(ctx context.Context, socketPath string, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		dialCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		c, err := dialAgent(dialCtx, socketPath)
		cancel()
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout dialing %s", socketPath)
}
