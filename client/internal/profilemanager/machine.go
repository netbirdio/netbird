package profilemanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/util"
)

const (
	machineIdentityFile = "machine.json"
	machineStateFile    = "machine.state.json"
)

// errForeignFile marks a file that someone other than the daemon may have
// written or can access.
var errForeignFile = errors.New("not only the daemon's")

// machineIdentity is everything the machine peer keeps on disk: who it is, not
// what its connection does. The settings come from the defaults and the MDM
// policy on every load.
type machineIdentity struct {
	PrivateKey string
	SSHKey     string
	AuthKey    string
}

// MachineStatePath returns the state file of the machine connection. It is
// separate from the state of every profile, so cleaning up after a profile
// leaves the machine connection alone.
func MachineStatePath() string {
	return filepath.Join(DefaultConfigPathDir, machineStateFile)
}

// MachineIdentityExists reports whether the machine peer was created before.
func MachineIdentityExists() bool {
	_, err := os.Lstat(filepath.Join(DefaultConfigPathDir, machineIdentityFile))
	return err == nil
}

// LoadMachineConfig returns the config of the machine peer under policy,
// creating its identity on first use. The machine peer is not a profile: it is
// not listed, and no daemon request can select or change it.
func LoadMachineConfig(policy *mdm.Policy) (*Config, error) {
	path := filepath.Join(DefaultConfigPathDir, machineIdentityFile)
	identity, err := readMachineIdentity(path)
	if err != nil {
		return nil, err
	}

	config, err := createNewConfig(ConfigInput{})
	if err != nil {
		return nil, fmt.Errorf("create machine config: %w", err)
	}
	config.PrivateKey = identity.PrivateKey
	config.SSHKey = identity.SSHKey
	config.AuthKey = identity.AuthKey

	generated, err := config.EnsureIdentity()
	if err != nil {
		return nil, fmt.Errorf("generate machine identity: %w", err)
	}
	if generated {
		identity = machineIdentity{PrivateKey: config.PrivateKey, SSHKey: config.SSHKey, AuthKey: config.AuthKey}
		if err := util.WriteJsonWithRestrictedPermission(context.Background(), path, identity); err != nil {
			return nil, fmt.Errorf("write machine identity: %w", err)
		}
	}

	config.ApplyMDMPolicy(policy)
	config.Registration = RegistrationSetupKey
	// The policy asks for the machine connection by itself; turning off
	// autoconnect is about the users' profiles.
	config.DisableAutoConnect = false
	return config, nil
}

// DiscardForeignMachineState removes the state file of the machine connection
// when someone other than the daemon may have written it. The daemon undoes
// with its own rights what the file lists.
func DiscardForeignMachineState() error {
	_, err := readMachineFile(MachineStatePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// readMachineIdentity returns the stored identity, or an empty one when there
// is none yet. A file that cannot be parsed or that someone else may know is
// replaced by a new identity, which the setup key can enroll again; one that
// cannot be read is an error.
func readMachineIdentity(path string) (machineIdentity, error) {
	data, err := readMachineFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return machineIdentity{}, nil
	}
	if err != nil {
		return machineIdentity{}, fmt.Errorf("read machine identity: %w", err)
	}

	var identity machineIdentity
	if err := json.Unmarshal(data, &identity); err != nil {
		log.Warnf("machine identity %s cannot be parsed, creating a new one: %v", path, err)
		return machineIdentity{}, nil
	}
	return identity, nil
}

// readMachineFile reads a file only the daemon may have written. It removes one
// that others own or can access and reports os.ErrNotExist for it, also when
// they shut the daemon out of it or put a directory or a link in its place. A
// file whose access rights cannot be read is kept and reported as an error.
func readMachineFile(path string) ([]byte, error) {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, removeForeignFile(path, fmt.Errorf("not a regular file: %s", info.Mode().Type()))
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrPermission) {
		return nil, removeForeignFile(path, err)
	}
	if err != nil {
		return nil, err
	}
	data, err := readIfOwn(f)
	if closeErr := f.Close(); closeErr != nil {
		log.Debugf("close %s: %v", path, closeErr)
	}
	if errors.Is(err, errForeignFile) {
		return nil, removeForeignFile(path, err)
	}
	return data, err
}

// readIfOwn reads f unless it is foreign, which it reports as errForeignFile.
func readIfOwn(f *os.File) ([]byte, error) {
	if err := checkMachineFile(f); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// removeForeignFile removes path and returns os.ErrNotExist once it is gone. A
// directory with content is moved aside: deleting the content could follow a
// link its owner swaps in meanwhile.
func removeForeignFile(path string, reason error) error {
	log.Warnf("removing %s: %v", path, reason)
	// Takes the directory back too, which allows removing any file in it.
	if err := util.EnforcePermission(path); err != nil {
		return fmt.Errorf("take over the directory of %s: %w", path, err)
	}
	if err := os.Remove(path); err != nil {
		aside := fmt.Sprintf("%s.foreign-%d", path, time.Now().UnixNano())
		if renameErr := os.Rename(path, aside); renameErr != nil {
			return errors.Join(err, renameErr)
		}
	}
	return os.ErrNotExist
}
