//go:build !windows && !js

package filedrop

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"

	log "github.com/sirupsen/logrus"
)

type fileOwner struct {
	uid   int
	gid   int
	adopt bool
}

func enforcesOwnership() bool {
	return os.Geteuid() == 0
}

func trustedOwner(root *os.Root, expected string) (fileOwner, error) {
	if !enforcesOwnership() {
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
