package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/go-multierror"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	nberrors "github.com/netbirdio/netbird/client/errors"
	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/routemanager/systemops"
	"github.com/netbirdio/netbird/client/internal/statemanager"
	"github.com/netbirdio/netbird/client/proto"
)

// ListStates returns a list of all saved states
func (s *Server) ListStates(_ context.Context, _ *proto.ListStatesRequest) (*proto.ListStatesResponse, error) {
	mgr := statemanager.New(s.profileManager.GetStatePath())

	stateNames, err := mgr.GetSavedStateNames()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to get saved state names: %v", err)
	}

	states := make([]*proto.State, 0, len(stateNames))
	for _, name := range stateNames {
		states = append(states, &proto.State{
			Name: name,
		})
	}

	return &proto.ListStatesResponse{
		States: states,
	}, nil
}

// CleanState handles cleaning of states (performing cleanup operations)
func (s *Server) CleanState(ctx context.Context, req *proto.CleanStateRequest) (*proto.CleanStateResponse, error) {
	if s.connectClient != nil && (s.connectClient.Status() == internal.StatusConnected || s.connectClient.Status() == internal.StatusConnecting) {
		return nil, status.Errorf(codes.FailedPrecondition, "cannot clean state while connecting or connected, run 'netbird down' first.")
	}

	statePath := s.profileManager.GetStatePath()

	if req.All {
		return cleanAllStates(ctx, statePath)
	}

	return cleanStateByName(ctx, statePath, req.StateName)
}

// cleanAllStates cleans up every saved state and reports how many are gone.
// A state its cleanup kept because something still uses it stays in the file
// and is not counted. When the states cannot be counted before the cleanup, it
// still runs, and a successful run reports none cleaned.
func cleanAllStates(ctx context.Context, statePath string) (*proto.CleanStateResponse, error) {
	// A failed count must not stop the cleanup: some of its steps, such as
	// flushing marked routes, do not depend on the state file.
	before, countErr := statemanager.New(statePath).GetSavedStateNames()
	if err := RestoreResidualState(ctx, statePath); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to clean all states: %v", err)
	}
	after, err := statemanager.New(statePath).GetSavedStateNames()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to get state count: %v", err)
	}
	if countErr != nil {
		log.Warnf("states cleaned, but how many is unknown: count before cleanup: %v", countErr)
		return &proto.CleanStateResponse{}, nil
	}
	return &proto.CleanStateResponse{
		CleanedStates: int32(max(len(before)-len(after), 0)), //nolint:gosec // bounded by the number of saved states
	}, nil
}

// cleanStateByName cleans up one saved state. A state that is still in use is
// kept and reported with codes.Aborted and the reason, not counted as cleaned.
func cleanStateByName(ctx context.Context, statePath, name string) (*proto.CleanStateResponse, error) {
	mgr := statemanager.New(statePath)
	registerStates(mgr)

	cleanErr := mgr.CleanupStateByName(name)

	// A kept or failed state may have been reduced by its cleanup, so it is
	// saved too.
	if err := mgr.PersistState(ctx); err != nil {
		if cleanErr != nil {
			log.Warnf("clean state %s: %v", name, cleanErr)
		}
		return nil, status.Errorf(codes.Internal, "failed to persist state changes: %v", err)
	}

	switch {
	case errors.Is(cleanErr, statemanager.ErrStateRetained):
		return nil, status.Error(codes.Aborted, cleanErr.Error())
	case cleanErr != nil:
		return nil, status.Errorf(codes.Internal, "failed to clean state %s: %v", name, cleanErr)
	}
	return &proto.CleanStateResponse{
		CleanedStates: 1,
	}, nil
}

// DeleteState handles deletion of states without cleanup
func (s *Server) DeleteState(ctx context.Context, req *proto.DeleteStateRequest) (*proto.DeleteStateResponse, error) {
	if s.connectClient != nil && (s.connectClient.Status() == internal.StatusConnected || s.connectClient.Status() == internal.StatusConnecting) {
		return nil, status.Errorf(codes.FailedPrecondition, "cannot clean state while connecting or connected, run 'netbird down' first.")
	}

	mgr := statemanager.New(s.profileManager.GetStatePath())

	var count int
	var err error

	if req.All {
		count, err = mgr.DeleteAllStates()
	} else {
		err = mgr.DeleteStateByName(req.StateName)
		if err == nil {
			count = 1
		}
	}

	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to delete state: %v", err)
	}

	// Persist the changes
	if err := mgr.PersistState(ctx); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to persist state changes: %v", err)
	}

	return &proto.DeleteStateResponse{
		DeletedStates: int32(count),
	}, nil
}

// RestoreResidualState checks if the client was not shut down in a clean way and restores residual if required.
// Otherwise, we might not be able to connect to the management server to retrieve new config.
func RestoreResidualState(ctx context.Context, statePath string) error {
	if statePath == "" {
		return nil
	}

	mgr := statemanager.New(statePath)

	// register the states we are interested in restoring
	registerStates(mgr)

	var merr *multierror.Error

	if err := mgr.PerformCleanup(); err != nil {
		merr = multierror.Append(merr, fmt.Errorf("perform cleanup: %w", err))
	}

	// persist state regardless of cleanup outcome. It could've succeeded partially
	if err := mgr.PersistState(ctx); err != nil {
		merr = multierror.Append(merr, fmt.Errorf("persist state: %w", err))
	}

	// clean up any remaining routes independently of the state file
	if err := systemops.New(nil, nil).FlushMarkedRoutes(); err != nil {
		merr = multierror.Append(merr, fmt.Errorf("flush marked routes: %w", err))
	}

	return nberrors.FormatErrorOrNil(merr)
}
