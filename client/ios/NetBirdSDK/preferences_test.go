//go:build ios

package NetBirdSDK

import (
	"path/filepath"
	"testing"

	"github.com/netbirdio/netbird/client/internal/profilemanager"
)

func TestPreferences_DefaultValues(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "netbird.json")
	stateFile := filepath.Join(t.TempDir(), "state.json")
	p := NewPreferences(cfgFile, stateFile)
	defaultVar, err := p.GetAdminURL()
	if err != nil {
		t.Fatalf("failed to read default value: %s", err)
	}

	if defaultVar != profilemanager.DefaultAdminURL {
		t.Errorf("invalid default admin url: %s", defaultVar)
	}

	defaultVar, err = p.GetManagementURL()
	if err != nil {
		t.Fatalf("failed to read default management URL: %s", err)
	}

	if defaultVar != profilemanager.DefaultManagementURL {
		t.Errorf("invalid default management url: %s", defaultVar)
	}

	hasPSK, err := p.HasPreSharedKey()
	if err != nil {
		t.Fatalf("failed to read default preshared key presence: %s", err)
	}

	if hasPSK {
		t.Errorf("unexpected preshared key presence on fresh config")
	}
}

func TestPreferences_ReadUncommitedValues(t *testing.T) {
	exampleString := "exampleString"
	cfgFile := filepath.Join(t.TempDir(), "netbird.json")
	stateFile := filepath.Join(t.TempDir(), "state.json")
	p := NewPreferences(cfgFile, stateFile)

	// The admin URL is deprecated: setting it is a no-op.
	p.SetAdminURL(exampleString)
	resp, err := p.GetAdminURL()
	if err != nil {
		t.Fatalf("failed to read admin url: %s", err)
	}

	if resp != profilemanager.DefaultAdminURL {
		t.Errorf("unexpected admin url: %s", resp)
	}

	p.SetManagementURL(exampleString)
	resp, err = p.GetManagementURL()
	if err != nil {
		t.Fatalf("failed to read management url: %s", err)
	}

	if resp != exampleString {
		t.Errorf("unexpected management url: %s", resp)
	}

	p.SetPreSharedKey(exampleString)
	hasPSK, err := p.HasPreSharedKey()
	if err != nil {
		t.Fatalf("failed to read preshared key presence: %s", err)
	}

	if !hasPSK {
		t.Errorf("expected preshared key presence after staging one")
	}
}

func TestPreferences_Commit(t *testing.T) {
	exampleURL := "https://myurl.com:443"
	examplePresharedKey := "topsecret"
	cfgFile := filepath.Join(t.TempDir(), "netbird.json")
	stateFile := filepath.Join(t.TempDir(), "state.json")
	p := NewPreferences(cfgFile, stateFile)

	p.SetAdminURL(exampleURL)
	p.SetManagementURL(exampleURL)
	p.SetPreSharedKey(examplePresharedKey)

	err := p.Commit()
	if err != nil {
		t.Fatalf("failed to save changes: %s", err)
	}

	p = NewPreferences(cfgFile, stateFile)
	resp, err := p.GetAdminURL()
	if err != nil {
		t.Fatalf("failed to read admin url: %s", err)
	}

	if resp != profilemanager.DefaultAdminURL {
		t.Errorf("unexpected admin url: %s", resp)
	}

	resp, err = p.GetManagementURL()
	if err != nil {
		t.Fatalf("failed to read management url: %s", err)
	}

	if resp != exampleURL {
		t.Errorf("unexpected management url: %s", resp)
	}

	hasPSK, err := p.HasPreSharedKey()
	if err != nil {
		t.Fatalf("failed to read preshared key presence: %s", err)
	}

	if !hasPSK {
		t.Errorf("expected preshared key presence after commit")
	}
}

func TestPreferences_MLKEMCommit(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "netbird.json")
	p := NewPreferences(cfgFile, filepath.Join(t.TempDir(), "state.json"))

	p.SetMLKEMEnabled(true)
	p.SetMLKEMStrict(true)
	if err := p.Commit(); err != nil {
		t.Fatalf("failed to save changes: %s", err)
	}

	p = NewPreferences(cfgFile, filepath.Join(t.TempDir(), "state.json"))
	enabled, err := p.GetMLKEMEnabled()
	if err != nil {
		t.Fatalf("failed to read ML-KEM enabled: %s", err)
	}
	if !enabled {
		t.Errorf("ML-KEM enabled must survive a commit")
	}
	strict, err := p.GetMLKEMStrict()
	if err != nil {
		t.Fatalf("failed to read ML-KEM strict: %s", err)
	}
	if !strict {
		t.Errorf("ML-KEM strict must survive a commit")
	}
}

func TestPreferences_MDMMLKEMBeatsLocalValues(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "netbird.json")
	p := NewPreferences(cfgFile, filepath.Join(t.TempDir(), "state.json"))
	p.SetMLKEMEnabled(true)
	p.SetMLKEMStrict(false)
	p.SetMDMPolicyFetcher(jsonFetcher(`{"mlkemEnabled": false, "mlkemStrict": "true"}`))

	enabled, err := p.GetMLKEMEnabled()
	if err != nil {
		t.Fatalf("failed to read ML-KEM enabled: %s", err)
	}
	if enabled {
		t.Errorf("the MDM mlkemEnabled value must win over the staged local value")
	}
	strict, err := p.GetMLKEMStrict()
	if err != nil {
		t.Fatalf("failed to read ML-KEM strict: %s", err)
	}
	if !strict {
		t.Errorf("the MDM mlkemStrict value must win over the staged local value")
	}
}

type jsonFetcher string

func (f jsonFetcher) FetchJSON() string { return string(f) }
