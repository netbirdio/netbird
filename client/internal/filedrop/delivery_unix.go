//go:build !windows && !js

package filedrop

import (
	"os"
	"syscall"

	log "github.com/sirupsen/logrus"
)

type fileOwner struct {
	uid   int
	gid   int
	adopt bool
}

func destinationOwner(root *os.Root) fileOwner {
	info, err := root.Stat(".")
	if err != nil {
		log.Debugf("stat destination dir: %v", err)
		return fileOwner{}
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileOwner{}
	}
	if os.Geteuid() != 0 || int(stat.Uid) == os.Geteuid() {
		return fileOwner{}
	}
	return fileOwner{uid: int(stat.Uid), gid: int(stat.Gid), adopt: true}
}

func (o fileOwner) apply(root *os.Root, name string) {
	if !o.adopt {
		return
	}
	if err := root.Lchown(name, o.uid, o.gid); err != nil {
		log.Debugf("failed to adopt owner for %s: %v", name, err)
	}
}
