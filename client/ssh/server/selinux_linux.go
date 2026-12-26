//go:build linux

package server

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/netbirdio/netbird/client/internal/getent"
	log "github.com/sirupsen/logrus"
)

const (
	selinuxEnforcePath = "/sys/fs/selinux/enforce"
	selinuxFSRoot      = "/sys/fs/selinux"
	selinuxRootDir     = "/etc/selinux"
	selinuxExecAttr    = "/proc/thread-self/attr/exec"
	selinuxCurrentAttr = "/proc/thread-self/attr/current"

	// helperType is the domain of the helper that starts the session processes.
	helperType = "netbird_ssh_t"

	defaultSELinuxType = "targeted"
	defaultSEUser      = "__default__"
	unconfinedSEUser   = "unconfined_u"

	// sshdRoleType is the role and type sshd logs users in from. The default login contexts
	// are looked up as if sshd had accepted the session, so a NetBird session gets what an
	// sshd session of the same user would.
	sshdRoleType = "system_r:sshd_t"

	// maxAccessReply bounds the reply read from the kernel's access interface.
	maxAccessReply = 4096
)

// selinuxLookup resolves the context a user's session runs in from the loaded policy
// and its configuration files.
type selinuxLookup struct {
	rootDir string
	// canTransition reports whether the loaded policy lets a process in the from context
	// change to the candidate context. A candidate the policy does not accept as a valid
	// context is not an error, it is a context the process cannot change to.
	canTransition func(from, candidate string) (bool, error)
	// applier is the context of the process that sets the session context, when it is the
	// helper domain. A candidate has to be reachable from it as well as from sshd, or the
	// helper would select a context it then cannot enter.
	applier string
}

func newSELinuxLookup() *selinuxLookup {
	return &selinuxLookup{rootDir: selinuxRootDir, canTransition: kernelPolicy{root: selinuxFSRoot}.canTransition}
}

// selinuxEnabled reports whether the running kernel has SELinux enabled. Only a missing
// enforce file means it is not: a file that exists but cannot be examined counts as enabled,
// so a failure never skips the session context.
func selinuxEnabled() bool {
	return pathMayExist(selinuxEnforcePath)
}

// pathMayExist is false only when path is known not to exist.
func pathMayExist(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// failClosedOnGroupError reports whether a session has to be refused when the user's
// supplementary groups cannot be enumerated: the host enforces SELinux policy, whose
// %group mappings are matched against that list, and a substitute list could select a
// less confined context than the one the user is mapped to.
func failClosedOnGroupError() bool {
	return selinuxEnabled() && newSELinuxLookup().hasPolicy() && selinuxEnforcing()
}

// sessionExecContext returns the context a session of username has to start in, or an
// empty string when there is nothing to set: SELinux is disabled, the host has no policy
// files (a container on an SELinux host), or the lookup failed while SELinux is permissive,
// where sshd also lets the login continue. While enforcing, a failed lookup is an error,
// and so is a group list that could not be resolved, as it may hold a group mapping. The
// group IDs are only resolved to names when there is a lookup to match them against.
func sessionExecContext(username string, gids []uint32) (string, error) {
	l := activeSELinuxLookup()
	if l == nil {
		return "", nil
	}
	l.applier = helperDomain()
	groups, groupsErr := groupNames(gids)
	return l.resolveSessionContext(username, groups, groupsErr, selinuxEnforcing())
}

// helperDomain returns the context of the calling thread when it runs in the session helper
// domain, and an empty string otherwise.
func helperDomain() string {
	data, err := os.ReadFile(selinuxCurrentAttr)
	if err != nil {
		return ""
	}

	current := strings.Trim(string(data), "\x00\n ")
	if !strings.Contains(current, ":"+helperType+":") {
		return ""
	}
	return current
}

// activeSELinuxLookup returns the lookup of the host, or nil when SELinux is disabled or the
// host has no policy to look up, as in a container on an SELinux host.
func activeSELinuxLookup() *selinuxLookup {
	if !selinuxEnabled() {
		return nil
	}

	l := newSELinuxLookup()
	if !l.hasPolicy() {
		log.Debugf("SELinux is enabled but %s has no policy, not setting a session context", l.rootDir)
		return nil
	}
	return l
}

func (l *selinuxLookup) resolveSessionContext(username string, groups []string, groupsErr error, enforcing bool) (string, error) {
	var ctx string
	err := groupsErr
	if err != nil {
		err = fmt.Errorf("resolve groups of %q: %w", username, err)
	} else {
		ctx, err = l.defaultContext(username, groups)
	}

	if err != nil && !enforcing {
		log.Warnf("resolve SELinux session context of %s, continuing as SELinux is permissive: %v", username, err)
		return "", nil
	}
	return ctx, err
}

// checkLoginContext refuses an interactive session of a user that sshd would not let in.
// The session is started through login, whose PAM stack picks the context starting from the
// local login domain, which may reach SELinux users that sshd cannot (sysadm_u without
// ssh_sysadm_login). The context is left to login: only the refusal is decided here, with
// the lookup the command sessions use.
func checkLoginContext(username string, groups []string, groupsErr error) error {
	l := activeSELinuxLookup()
	if l == nil {
		return nil
	}
	return l.checkLogin(username, groups, groupsErr, selinuxEnforcing())
}

func (l *selinuxLookup) checkLogin(username string, groups []string, groupsErr error, enforcing bool) error {
	if _, err := l.resolveSessionContext(username, groups, groupsErr, enforcing); err != nil {
		return fmt.Errorf("%w: %w", errSessionContextRefused, err)
	}
	return nil
}

// needsSessionContext reports whether sessions of username must be started through the
// helper that sets their SELinux context. su cannot do it, because its PAM stack carries no
// pam_selinux, so it is only left in place for users mapped to the unconfined SELinux user,
// where the daemon's own transition gives the same result. A user that cannot be mapped, or
// whose groups could not be resolved, is treated as needing the helper, which refuses the
// session if the context cannot be resolved.
func needsSessionContext(username string, groups []string, groupsErr error) bool {
	if !selinuxEnabled() {
		return false
	}
	l := newSELinuxLookup()
	return l.hasPolicy() && l.needsContext(username, groups, groupsErr)
}

func (l *selinuxLookup) needsContext(username string, groups []string, groupsErr error) bool {
	return groupsErr != nil || l.isConfined(username, groups)
}

// isConfined reports whether username maps to a SELinux user other than the unconfined one,
// or to none that can be determined.
func (l *selinuxLookup) isConfined(username string, groups []string) bool {
	seuser, _, err := l.seuser(username, groups)
	return err != nil || seuser != unconfinedSEUser
}

// localGroupNames returns the names of the groups u belongs to, for the group entries in
// seusers, see resolveGroupNames.
func localGroupNames(u *user.User) ([]string, error) {
	if !selinuxEnabled() || !newSELinuxLookup().hasPolicy() {
		return nil, nil
	}

	ids, err := getent.GroupIDsStrict(u)
	if err != nil {
		return nil, fmt.Errorf("list groups of %q: %w", u.Username, err)
	}

	names, unnamed, err := resolveGroupNames(ids)
	if err != nil {
		return nil, err
	}
	if len(unnamed) > 0 {
		log.Debugf("groups %v of %q have no name, they cannot match a SELinux group mapping", unnamed, u.Username)
	}
	return names, nil
}

// ExecInSessionContext drops privileges and replaces the current process with argv, started
// in the SELinux context of the target user. It reports false without doing anything when
// there is no context to set, and returns only if the context cannot be resolved or the exec
// fails. Serving in process after the drop would leave the session in the helper's own
// domain, which has none of the user's file access.
func (pd *PrivilegeDropper) ExecInSessionContext(config ExecutorConfig, argv []string) (bool, error) {
	// The exec attribute is per thread; the process is replaced, so the lock is not released.
	runtime.LockOSThread()

	sessionContext, err := sessionExecContext(config.Username, config.Groups)
	if err != nil {
		return false, fmt.Errorf("resolve session context: %w", err)
	}
	if sessionContext == "" {
		runtime.UnlockOSThread()
		return false, nil
	}

	if err := pd.DropPrivileges(config.UID, config.GID, config.Groups); err != nil {
		return false, fmt.Errorf("drop privileges: %w", err)
	}
	if err := setExecContext(sessionContext); err != nil {
		return false, fmt.Errorf("set session context: %w", err)
	}

	exe, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("find executable: %w", err)
	}
	return true, syscall.Exec(exe, argv, os.Environ())
}

// selinuxEnforcing reports whether SELinux denies, rather than only logs. An enforce file
// that cannot be read counts as enforcing, so a failure never loosens the check.
func selinuxEnforcing() bool {
	return readEnforcing(selinuxEnforcePath)
}

func readEnforcing(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	return strings.TrimSpace(string(data)) != "0"
}

// setExecContext sets the context the next exec of the calling thread starts in. The
// attribute is per thread, so the caller must stay on one locked OS thread from this call
// to the fork that starts the session.
func setExecContext(ctx string) error {
	return writeExecContext(selinuxExecAttr, ctx)
}

func writeExecContext(path, ctx string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open exec context attribute: %w", err)
	}
	if _, err := f.WriteString(ctx); err != nil {
		_ = f.Close()
		return fmt.Errorf("write exec context %q: %w", ctx, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close exec context attribute: %w", err)
	}
	return nil
}

// hasPolicy reports whether the policy of the host is installed, which is the case unless its
// directory is known not to exist, as on a container on an SELinux host. An installed policy
// whose seusers file is missing or unreadable is not absent: the lookup fails, and an
// enforcing host refuses the session.
func (l *selinuxLookup) hasPolicy() bool {
	dir, err := l.policyDir()
	if err != nil {
		// The policy type cannot be told, so the policy cannot be known to be absent.
		return true
	}
	return pathMayExist(dir)
}

func (l *selinuxLookup) policyDir() (string, error) {
	policy, err := policyType(l.rootDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(l.rootDir, policy), nil
}

// policyType reads SELINUXTYPE from the SELinux config, defaulting to targeted when the
// config or the setting is absent. A config that exists but cannot be read is an error, as
// guessing the default could point at a policy directory the host does not have.
func policyType(rootDir string) (string, error) {
	f, err := os.Open(filepath.Join(rootDir, "config"))
	if errors.Is(err, fs.ErrNotExist) {
		return defaultSELinuxType, nil
	}
	if err != nil {
		return "", fmt.Errorf("open SELinux config: %w", err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(scanner.Text()), "=")
		if ok && strings.TrimSpace(key) == "SELINUXTYPE" && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("read SELinux config: %w", err)
	}
	return defaultSELinuxType, nil
}

// defaultContext picks the context a login of username gets: the first context in the
// preference order that the policy accepts for the user's SELinux identity and lets sshd
// change to, which is what libselinux get_ordered_context_list does.
func (l *selinuxLookup) defaultContext(username string, groups []string) (string, error) {
	seuser, level, err := l.seuser(username, groups)
	if err != nil {
		return "", fmt.Errorf("look up SELinux user of %q: %w", username, err)
	}

	from := "system_u:" + sshdRoleType
	if level != "" {
		from += ":" + level
	}

	prefs, err := l.preferences(seuser)
	if err != nil {
		return "", fmt.Errorf("read login contexts of SELinux user %q: %w", seuser, err)
	}

	for _, pref := range prefs {
		candidate := seuser + ":" + pref
		if level != "" {
			candidate += ":" + level
		}

		ok, err := l.canTransition(from, candidate)
		if err != nil {
			return "", fmt.Errorf("check context %q: %w", candidate, err)
		}
		if !ok {
			continue
		}

		if l.applier != "" {
			ok, err = l.canTransition(l.applier, candidate)
			if err != nil {
				return "", fmt.Errorf("check context %q for the helper: %w", candidate, err)
			}
			if !ok {
				log.Debugf("SELinux context %s is valid for sshd but the session helper cannot enter it", candidate)
				continue
			}
		}
		return candidate, nil
	}
	return "", fmt.Errorf("no default context for SELinux user %q", seuser)
}

// seuser maps a login name to its SELinux user and level: an exact entry first, then an
// entry for one of the user's groups, then the default.
func (l *selinuxLookup) seuser(username string, groups []string) (string, string, error) {
	dir, err := l.policyDir()
	if err != nil {
		return "", "", err
	}
	entries, err := readColonFile(filepath.Join(dir, "seusers"))
	if err != nil {
		return "", "", err
	}

	var groupHit, defaultHit []string
	for _, e := range entries {
		if len(e) < 2 {
			continue
		}
		switch {
		case e[0] == username:
			return e[1], levelOf(e), nil
		case strings.HasPrefix(e[0], "%") && groupHit == nil && slices.Contains(groups, e[0][1:]):
			groupHit = e
		case e[0] == defaultSEUser:
			defaultHit = e
		}
	}
	if groupHit != nil {
		return groupHit[1], levelOf(groupHit), nil
	}
	if defaultHit != nil {
		return defaultHit[1], levelOf(defaultHit), nil
	}
	return "", "", errors.New("no matching entry in seusers")
}

// preferences returns the role:type pairs a login may start in, most preferred first. The
// per-user file takes precedence over the default contexts.
func (l *selinuxLookup) preferences(seuser string) ([]string, error) {
	dir, err := l.policyDir()
	if err != nil {
		return nil, err
	}

	var prefs []string
	for _, path := range []string{
		filepath.Join(dir, "contexts", "users", seuser),
		filepath.Join(dir, "contexts", "default_contexts"),
	} {
		p, err := loginPreferences(path)
		if err != nil {
			return nil, err
		}
		prefs = append(prefs, p...)
	}
	return prefs, nil
}

// loginPreferences reads the preferred role:type pairs listed for logins from sshd in a
// default_contexts style file. Each line starts with the originating role:type, followed
// by the contexts to try. A missing file lists none, while one that cannot be read is an
// error: dropping its preferences would let a later file rank a less confined context first.
func loginPreferences(path string) ([]string, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var prefs []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if roleType(fields[0]) != sshdRoleType {
			continue
		}
		for _, entry := range fields[1:] {
			prefs = append(prefs, roleType(entry))
		}
	}
	return prefs, scanner.Err()
}

// roleType returns the role:type pair of a role:type[:level] entry of a default contexts file.
func roleType(entry string) string {
	parts := strings.Split(entry, ":")
	if len(parts) < 2 {
		return entry
	}
	return parts[0] + ":" + parts[1]
}

// contextRoleType returns the role:type pair of a full user:role:type[:level] context, with
// or without an MLS range.
func contextRoleType(ctx string) string {
	parts := strings.Split(ctx, ":")
	if len(parts) < 3 {
		return ctx
	}
	return parts[1] + ":" + parts[2]
}

func levelOf(entry []string) string {
	if len(entry) < 3 {
		return ""
	}
	return strings.Join(entry[2:], ":")
}

// readColonFile reads a file of colon separated records, skipping comments and blank lines.
func readColonFile(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var records [][]string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		records = append(records, strings.Split(line, ":"))
	}
	return records, scanner.Err()
}

// kernelPolicy answers questions about the loaded policy through selinuxfs.
type kernelPolicy struct {
	root string
}

// canTransition reports whether the kernel accepts candidate as a context and the policy
// allows the process transition from the from context to it.
func (k kernelPolicy) canTransition(from, candidate string) (bool, error) {
	valid, err := k.validContext(candidate)
	if err != nil || !valid {
		return false, err
	}

	class, perm, err := k.transitionPermission()
	if err != nil {
		return false, err
	}
	return k.allowed(from, candidate, class, perm)
}

// validContext asks the kernel whether the context is valid under the loaded policy: the
// user may hold the role, the role may be in the type, and the level is in range.
func (k kernelPolicy) validContext(ctx string) (bool, error) {
	f, err := os.OpenFile(filepath.Join(k.root, "context"), os.O_WRONLY, 0)
	if err != nil {
		return false, fmt.Errorf("open context interface: %w", err)
	}
	defer func() { _ = f.Close() }()

	_, err = f.WriteString(ctx + "\x00")
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, syscall.EINVAL):
		return false, nil
	default:
		return false, fmt.Errorf("validate context %q: %w", ctx, err)
	}
}

// transitionPermission returns the class number of the process class and the permission bit
// of its transition permission, which the policy numbers itself.
func (k kernelPolicy) transitionPermission() (uint16, uint32, error) {
	class, err := readUintFile(filepath.Join(k.root, "class", "process", "index"))
	if err != nil {
		return 0, 0, fmt.Errorf("process class index: %w", err)
	}
	perm, err := readUintFile(filepath.Join(k.root, "class", "process", "perms", "transition"))
	if err != nil {
		return 0, 0, fmt.Errorf("transition permission index: %w", err)
	}
	if class == 0 || class > math.MaxUint16 || perm == 0 || perm > 32 {
		return 0, 0, fmt.Errorf("process class %d or transition permission %d out of range", class, perm)
	}
	return uint16(class), uint32(1) << (perm - 1), nil
}

// allowed asks the kernel access vector interface whether the policy grants the permission
// bit of the class from the source to the target context.
func (k kernelPolicy) allowed(from, target string, class uint16, perm uint32) (bool, error) {
	f, err := os.OpenFile(filepath.Join(k.root, "access"), os.O_RDWR, 0)
	if err != nil {
		return false, fmt.Errorf("open access interface: %w", err)
	}
	defer func() { _ = f.Close() }()

	if _, err := fmt.Fprintf(f, "%s %s %d %x", from, target, class, perm); err != nil {
		return false, fmt.Errorf("query access interface: %w", err)
	}

	buf := make([]byte, maxAccessReply)
	n, err := f.Read(buf)
	if err != nil {
		return false, fmt.Errorf("read access reply: %w", err)
	}
	return parseAccessReply(buf[:n], perm)
}

// parseAccessReply reads the allowed vector from an access interface reply, a line of hex
// vectors followed by the policy sequence number and flags, and reports whether it holds
// every bit of perm.
func parseAccessReply(reply []byte, perm uint32) (bool, error) {
	var allowed, decided, auditAllow, auditDeny uint32
	if _, err := fmt.Sscanf(strings.TrimRight(string(reply), "\x00\n"), "%x %x %x %x", &allowed, &decided, &auditAllow, &auditDeny); err != nil {
		return false, fmt.Errorf("parse access reply %q: %w", reply, err)
	}
	return allowed&perm == perm, nil
}

func readUintFile(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
}
