package filedrop

import (
	"fmt"
	"os"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

const (
	genericAll   = 0x10000000
	genericWrite = 0x40000000

	createInFolder = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA
)

type fileOwner struct{}

// DestinationOwnerFor returns the account to record for dir when the caller
// with the given SID asks for it as the destination. An unprivileged caller
// only gets a folder it could write to itself.
func DestinationOwnerFor(dir, sid string, privileged bool) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("open destination: %w", err)
	}
	defer closeRoot(root)

	sd, err := rootSecurity(root)
	if err != nil {
		return "", err
	}

	if privileged {
		owner, _, err := sd.Owner()
		if err != nil {
			return "", fmt.Errorf("read destination owner: %w", err)
		}
		return owner.String(), nil
	}

	if err := requireControl(sd, sid); err != nil {
		return "", err
	}
	return sid, nil
}

func enforcesOwnership() bool {
	return true
}

func trustedOwner(root *os.Root, expected string) (fileOwner, error) {
	sd, err := rootSecurity(root)
	if err != nil {
		return fileOwner{}, err
	}
	return fileOwner{}, requireControl(sd, expected)
}

func processOwner() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		log.Debugf("failed to read the process user: %v", err)
		return ""
	}
	return user.User.Sid.String()
}

func (fileOwner) apply(*os.Root, string) {}

func rootSecurity(root *os.Root) (*windows.SECURITY_DESCRIPTOR, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open destination handle: %w", err)
	}
	defer closeFile(dir)

	sd, err := windows.GetSecurityInfo(windows.Handle(dir.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("read destination security: %w", err)
	}
	return sd, nil
}

func requireControl(sd *windows.SECURITY_DESCRIPTOR, account string) error {
	if account == "" {
		return ErrUntrustedDestination
	}
	sid, err := windows.StringToSid(account)
	if err != nil {
		return fmt.Errorf("%w: unreadable account %q", ErrUntrustedDestination, account)
	}

	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read destination owner: %w", err)
	}
	if owner.Equals(sid) {
		return nil
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read destination access list: %w", err)
	}
	granted, err := grantsCreate(dacl, sid)
	if err != nil {
		return err
	}
	if !granted {
		return ErrUntrustedDestination
	}
	return nil
}

// grantsCreate reports whether the access list itself lets sid create entries
// in the folder. Only an entry naming sid counts, and any entry that is not a
// plain allow is taken as a refusal: rights reached through a group or narrowed
// by a deny are not worth guessing at here.
func grantsCreate(dacl *windows.ACL, sid *windows.SID) (bool, error) {
	if dacl == nil {
		return false, nil
	}

	granted := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, fmt.Errorf("read destination access entry %d: %w", i, err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Mask&(createInFolder|genericAll|genericWrite) == 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false, nil
		}

		//nolint:gosec // SidStart is the first uint32 of the variable-length SID that follows the ACE header.
		trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trustee.Equals(sid) && allowsCreate(ace.Mask) {
			granted = true
		}
	}
	return granted, nil
}

func allowsCreate(mask windows.ACCESS_MASK) bool {
	return mask&(genericAll|genericWrite) != 0 || mask&createInFolder == createInFolder
}
