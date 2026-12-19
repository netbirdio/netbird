package cmd

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/kardianos/service"
)

// newSVC wraps the service so Run also watches the program context:
// SetupCloseHandler consumes a signal that arrives before Notify registers
// and cancels the context instead, which would otherwise leave Run waiting
// forever. Everything else, including install, goes through the rc.d backend.
func newSVC(prg *program, conf *service.Config) (service.Service, error) {
	s, err := service.New(prg, conf)
	if err != nil {
		return nil, err
	}
	return &openbsdService{Service: s, prg: prg}, nil
}

type openbsdService struct {
	service.Service
	prg *program
}

func (s *openbsdService) Run() error {
	sigCh := make(chan os.Signal, 3)
	signal.Notify(sigCh, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(sigCh)

	if err := s.prg.Start(s); err != nil {
		return err
	}

	select {
	case <-sigCh:
	case <-s.prg.ctx.Done():
	}

	return s.prg.Stop(s)
}
