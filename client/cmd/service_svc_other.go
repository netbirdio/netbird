//go:build !ios && !android && !openbsd

package cmd

import "github.com/kardianos/service"

func newSVC(prg *program, conf *service.Config) (service.Service, error) {
	return service.New(prg, conf)
}
