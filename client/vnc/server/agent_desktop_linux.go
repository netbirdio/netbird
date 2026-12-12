//go:build linux && !android

package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// EnsureAgentDesktopEntry writes the .desktop entry the desktop portal uses to
// name the agent in its consent dialog, under the calling user's data dir. It
// runs inside the agent, as the user, so the file is never written by root into
// a directory the user controls. An entry that already has the right content is
// left alone.
func EnsureAgentDesktopEntry(exe string) error {
	dir, err := userApplicationsDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	path := filepath.Join(dir, AgentAppID+".desktop")
	want := []byte(agentDesktopEntry(exe))
	if have, err := os.ReadFile(path); err == nil && string(have) == string(want) {
		return nil
	}
	tmp, err := os.CreateTemp(dir, AgentAppID+".desktop.*")
	if err != nil {
		return fmt.Errorf("create desktop entry: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(want); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write desktop entry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close desktop entry: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return fmt.Errorf("chmod desktop entry: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("install desktop entry: %w", err)
	}
	return nil
}

// RemoveAgentDesktopEntry deletes the entry EnsureAgentDesktopEntry wrote, so
// the user's launcher data holds it only while an agent runs.
func RemoveAgentDesktopEntry() error {
	dir, err := userApplicationsDir()
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, AgentAppID+".desktop")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove desktop entry: %w", err)
	}
	return nil
}

func agentDesktopEntry(exe string) string {
	return fmt.Sprintf("[Desktop Entry]\nType=Application\nName=NetBird VNC Agent\nComment=Remote screen sharing for NetBird\nExec=%s %s\nNoDisplay=true\nTerminal=false\n", exe, vncAgentSubcommand)
}

func userApplicationsDir() (string, error) {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "applications"), nil
	}
	home := os.Getenv("HOME")
	if home == "" {
		return "", fmt.Errorf("neither XDG_DATA_HOME nor HOME is set")
	}
	return filepath.Join(home, ".local", "share", "applications"), nil
}
