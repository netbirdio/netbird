package profilemanager

import (
	"fmt"
	"os"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkMachineFile reports errForeignFile unless f belongs to a privileged
// account and grants access to nobody else, and any other error when it cannot
// tell. Every user can create the directory of the
// daemon before it is installed, and an ACL they protected on a file in it
// outlasts the one the daemon puts on the directory.
func checkMachineFile(f *os.File) error {
	trusted, err := machineFileAccounts()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read security info: %w", err)
	}

	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner: %w", err)
	}
	if !slices.ContainsFunc(trusted, owner.Equals) {
		return fmt.Errorf("%w: owned by %s", errForeignFile, owner)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("%w: no DACL, so everyone has access", errForeignFile)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d: %w", i, err)
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%w: ACE %d has unexpected type %d", errForeignFile, i, ace.Header.AceType)
		}
		//nolint:gosec // SidStart is the first uint32 of the variable-length SID that follows the ACE header.
		trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !slices.ContainsFunc(trusted, trustee.Equals) {
			return fmt.Errorf("%w: grants access to %s", errForeignFile, trustee)
		}
	}
	return nil
}

// machineFileAccounts are the accounts that may own and access these files:
// the ones that administer the device and the one the daemon runs as.
func machineFileAccounts() ([]*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read the user of this process: %w", err)
	}
	accounts := []*windows.SID{user.User.Sid}
	for _, wellKnown := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		sid, err := windows.CreateWellKnownSid(wellKnown)
		if err != nil {
			return nil, fmt.Errorf("create well-known SID %d: %w", wellKnown, err)
		}
		accounts = append(accounts, sid)
	}
	return accounts, nil
}
