//go:build !windows && !js

package filedrop

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	log "github.com/sirupsen/logrus"
)

type fileOwner struct {
	uid   int
	gid   int
	adopt bool
}

func openDestination(dir, expected string, create bool) (*os.Root, fileOwner, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) && create {
		root, err = createDestination(dir, expected)
	}
	if err != nil {
		return nil, fileOwner{}, err
	}

	owner, err := trustedOwner(root, expected)
	if err != nil {
		closeRoot(root)
		return nil, fileOwner{}, err
	}
	return root, owner, nil
}

func createDestination(dir, expected string) (*os.Root, error) {
	if os.Geteuid() != 0 {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		return os.OpenRoot(dir)
	}

	parent, missing, err := existingAncestor(dir)
	if err != nil {
		return nil, err
	}
	defer closeRoot(parent)

	owner, err := trustedOwner(parent, expected)
	if err != nil {
		return nil, err
	}

	rel := ""
	for _, name := range missing {
		rel = filepath.Join(rel, name)
		if err := parent.Mkdir(rel, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		owner.apply(parent, rel)
	}
	return parent.OpenRoot(rel)
}

func existingAncestor(dir string) (*os.Root, []string, error) {
	var missing []string
	for cur := filepath.Clean(dir); ; {
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil, nil, fs.ErrNotExist
		}
		missing = append([]string{filepath.Base(cur)}, missing...)

		root, err := os.OpenRoot(parent)
		if err == nil {
			return root, missing, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, err
		}
		cur = parent
	}
}

func trustedOwner(root *os.Root, expected string) (fileOwner, error) {
	if os.Geteuid() != 0 {
		return fileOwner{}, nil
	}

	info, err := root.Stat(".")
	if err != nil {
		return fileOwner{}, fmt.Errorf("stat destination: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileOwner{}, errors.New("cannot determine destination ownership")
	}

	if expected == "" || strconv.FormatUint(uint64(stat.Uid), 10) != expected {
		return fileOwner{}, ErrUntrustedDestination
	}
	return fileOwner{uid: int(stat.Uid), gid: int(stat.Gid), adopt: stat.Uid != 0}, nil
}

func processOwner() string {
	return strconv.Itoa(os.Geteuid())
}

func (o fileOwner) apply(root *os.Root, name string) {
	if !o.adopt {
		return
	}
	if err := root.Lchown(name, o.uid, o.gid); err != nil {
		log.Debugf("failed to adopt owner for %s: %v", name, err)
	}
}
