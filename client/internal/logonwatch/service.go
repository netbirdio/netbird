// Package logonwatch detects a Windows console logon and logoff so the
// daemon can hand a pre-logon (machine-identity) tunnel over to the signed-in
// user's own profile, and revert to the machine profile once that user signs
// off.
package logonwatch

var (
	EventTypeUnknown EventType = 0
	EventTypeLogon   EventType = 1
	EventTypeLogoff  EventType = 2
)

type EventType int

type detector interface {
	Register(callback func(eventType EventType)) error
	Deregister() error
}

// Service watches the OS for a console logon or logoff and forwards the
// event to a registered callback. Unsupported platforms get a detector that
// always errors, so New reports the limitation instead of watching nothing.
type Service struct {
	detector detector
}

func New() (*Service, error) {
	d, err := NewDetector()
	if err != nil {
		return nil, err
	}

	return &Service{
		detector: d,
	}, nil
}

func (s *Service) Register(callback func(eventType EventType)) error {
	return s.detector.Register(callback)
}

func (s *Service) Deregister() error {
	return s.detector.Deregister()
}
