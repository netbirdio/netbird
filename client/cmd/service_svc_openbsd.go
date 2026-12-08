package cmd

import (
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/kardianos/service"
)

var errServiceNotSupported = errors.New("not supported on OpenBSD, manage the daemon with an rc.d script and rcctl(8)")

// newSVC returns a service that can only run in the foreground.
// kardianos/service has no OpenBSD backend, so rc.d owns the lifecycle.
func newSVC(prg *program, conf *service.Config) (service.Service, error) {
	return &openbsdService{prg: prg, cfg: conf}, nil
}

type openbsdService struct {
	prg *program
	cfg *service.Config
}

// Run starts the program and blocks until a termination signal arrives,
// mirroring the kardianos/service run loop on the other Unix platforms.
func (s *openbsdService) Run() error {
	if err := s.prg.Start(s); err != nil {
		return err
	}

	sigCh := make(chan os.Signal, 3)
	signal.Notify(sigCh, syscall.SIGTERM, os.Interrupt)
	<-sigCh

	return s.prg.Stop(s)
}

func (s *openbsdService) Start() error     { return errServiceNotSupported }
func (s *openbsdService) Stop() error      { return errServiceNotSupported }
func (s *openbsdService) Restart() error   { return errServiceNotSupported }
func (s *openbsdService) Install() error   { return errServiceNotSupported }
func (s *openbsdService) Uninstall() error { return errServiceNotSupported }

func (s *openbsdService) Status() (service.Status, error) {
	return service.StatusUnknown, errServiceNotSupported
}

func (s *openbsdService) Logger(chan<- error) (service.Logger, error) {
	return service.ConsoleLogger, nil
}

func (s *openbsdService) SystemLogger(chan<- error) (service.Logger, error) {
	return service.ConsoleLogger, nil
}

func (s *openbsdService) String() string {
	if s.cfg.DisplayName != "" {
		return s.cfg.DisplayName
	}
	return s.cfg.Name
}

func (s *openbsdService) Platform() string {
	return "openbsd"
}
