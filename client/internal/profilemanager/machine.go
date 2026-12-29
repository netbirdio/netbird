package profilemanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/util"
)

const (
	machineIdentityFile = "machine.json"
	machineStateFile    = "machine.state.json"
)

// machineIdentity is everything the machine peer keeps on disk. Its settings
// are not stored: they come from the defaults and the MDM policy on every
// load, so the file cannot be used to change what the machine connection does.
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

// readMachineIdentity returns the stored identity, or an empty one when there
// is none yet. A file that cannot be parsed or that someone else may know is
// replaced by a new identity, which the setup key can enroll again; one that
// cannot be read is an error.
func readMachineIdentity(path string) (machineIdentity, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return machineIdentity{}, nil
	}
	if err != nil {
		return machineIdentity{}, fmt.Errorf("open machine identity: %w", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Debugf("close machine identity: %v", err)
		}
	}()

	if err := checkIdentityFile(f); err != nil {
		log.Warnf("machine identity %s is not only the daemon's, creating a new one: %v", path, err)
		return machineIdentity{}, nil
	}
	data, err := io.ReadAll(f)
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
