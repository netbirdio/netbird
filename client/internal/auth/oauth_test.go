package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	mgm "github.com/netbirdio/netbird/shared/management/client"
)

// stubFlow is a minimal OAuthFlow returned by the fake initializers below. requestErr, when set,
// is what its RequestAuthInfo returns, standing in for an IdP that rejects the flow.
type stubFlow struct {
	name       string
	hint       string
	requestErr error
}

func (s *stubFlow) RequestAuthInfo(context.Context) (AuthFlowInfo, error) {
	if s.requestErr != nil {
		return AuthFlowInfo{}, s.requestErr
	}
	return AuthFlowInfo{UserCode: s.name}, nil
}

func (s *stubFlow) WaitToken(context.Context, AuthFlowInfo) (TokenInfo, error) {
	return TokenInfo{}, nil
}

func (s *stubFlow) GetClientID(context.Context) string {
	return ""
}

func (s *stubFlow) SetLoginHint(hint string) {
	s.hint = hint
}

// stubInit returns a flow initializer that yields a named stub flow, or err when err is non-nil.
func stubInit(name string, err error) oauthFlowInit {
	return stubInitFlow(name, err, nil)
}

// stubInitFlow is stubInit with control over what the resulting flow's RequestAuthInfo returns.
func stubInitFlow(name string, initErr, requestErr error) oauthFlowInit {
	return oauthFlowInit{
		name: name,
		init: func(_ *Auth, _ *mgm.GrpcClient, hint string) (OAuthFlow, error) {
			if initErr != nil {
				return nil, initErr
			}
			return &stubFlow{name: name, hint: hint, requestErr: requestErr}, nil
		},
	}
}

// stubAuthFactory hands out an Auth without a management connection, which the stub
// initializers above never touch.
func stubAuthFactory(a *Auth) authFactory {
	return func(context.Context) (*Auth, func(), error) {
		return a, func() {}, nil
	}
}

func TestOAuthFlowWithFallback(t *testing.T) {
	notFound := status.Error(codes.NotFound, "no device authorization flow information available")
	unimplemented := status.Error(codes.Unimplemented, "unknown method")
	incompleteConfig := fmt.Errorf("%w: Client ID value is empty", errFlowNotConfigured)
	unreachable := status.Error(codes.Unavailable, "connection refused")

	tests := []struct {
		name          string
		flows         []oauthFlowInit
		expectedFlow  string
		expectedErr   string
		expectedNoSSO bool
	}{
		{
			name:         "preferred flow is used",
			flows:        []oauthFlowInit{stubInit("device", nil), stubInit("pkce", nil)},
			expectedFlow: "device",
		},
		{
			// the RedHat case: device code flow disabled on management, PKCE configured
			name:         "falls back when preferred flow is not configured",
			flows:        []oauthFlowInit{stubInit("device", notFound), stubInit("pkce", nil)},
			expectedFlow: "pkce",
		},
		{
			name:         "falls back on an incomplete flow configuration",
			flows:        []oauthFlowInit{stubInit("pkce", incompleteConfig), stubInit("device", nil)},
			expectedFlow: "device",
		},
		{
			name:        "does not fall back when the preferred flow fails for another reason",
			flows:       []oauthFlowInit{stubInit("pkce", unreachable), stubInit("device", nil)},
			expectedErr: "connection refused",
		},
		{
			// stays neutral about the remedy: --extend and SSH auth cannot use a setup key
			name:          "neither flow configured reports no SSO provider",
			flows:         []oauthFlowInit{stubInit("device", notFound), stubInit("pkce", notFound)},
			expectedErr:   "no SSO provider configured",
			expectedNoSSO: true,
		},
		{
			name:          "old server without the flow RPCs asks for an update",
			flows:         []oauthFlowInit{stubInit("device", unimplemented), stubInit("pkce", unimplemented)},
			expectedErr:   "does not support SSO providers",
			expectedNoSSO: true,
		},
	}

	mgmURL, err := url.Parse("https://api.netbird.io:443")
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &Auth{mgmURL: mgmURL}
			flow, err := oauthFlowWithFallback(a, nil, tt.flows, "user@example.com", stubAuthFactory(a))

			if tt.expectedErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.expectedErr)

				var ssoUnavailable *ssoUnavailableError
				assert.Equal(t, tt.expectedNoSSO, errors.As(err, &ssoUnavailable),
					"terminal SSO-unavailable classification mismatch for %v", err)
				return
			}

			require.NoError(t, err)
			stub := activeStub(t, flow)
			assert.Equal(t, tt.expectedFlow, stub.name)
			assert.Equal(t, "user@example.com", stub.hint, "login hint must be passed to the flow")
		})
	}
}

// activeStub unwraps the flow currently in use, which is behind a fallbackFlow whenever an
// untried flow is left.
func activeStub(t *testing.T, flow OAuthFlow) *stubFlow {
	t.Helper()

	if fallback, ok := flow.(*fallbackFlow); ok {
		flow = fallback.current()
	}

	stub, ok := flow.(*stubFlow)
	require.True(t, ok, "unexpected flow type %T", flow)
	return stub
}

// TestFallbackFlowRequestAuthInfo covers the failure the RedHat report hit: management hands out
// a device flow configuration, but the IdP does not serve the grant and only says so when the
// device code is requested.
func TestFallbackFlowRequestAuthInfo(t *testing.T) {
	mgmURL, err := url.Parse("https://api.netbird.io:443")
	require.NoError(t, err)
	a := &Auth{mgmURL: mgmURL}

	idpRejects := fmt.Errorf("%w: request device code returned status 404", errFlowNotConfigured)

	t.Run("swaps in the untried flow", func(t *testing.T) {
		flows := []oauthFlowInit{stubInitFlow("device", nil, idpRejects), stubInit("pkce", nil)}

		flow, err := oauthFlowWithFallback(a, nil, flows, "", stubAuthFactory(a))
		require.NoError(t, err)
		require.Equal(t, "device", activeStub(t, flow).name)

		info, err := flow.RequestAuthInfo(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "pkce", info.UserCode, "the request must be served by the fallback flow")
		assert.Equal(t, "pkce", activeStub(t, flow).name, "the fallback flow must stay active for WaitToken")
	})

	t.Run("reports no SSO provider and keeps the IdP error when nothing else is configured", func(t *testing.T) {
		flows := []oauthFlowInit{
			stubInitFlow("device", nil, idpRejects),
			stubInit("pkce", status.Error(codes.NotFound, "no pkce authorization flow information available")),
		}

		flow, err := oauthFlowWithFallback(a, nil, flows, "", stubAuthFactory(a))
		require.NoError(t, err)

		_, err = flow.RequestAuthInfo(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status 404", "the IdP error must survive")
		assert.True(t, IsSSOUnavailable(err), "no flow left is final, callers must not retry")
	})

	t.Run("keeps the original error when the fallback cannot reach management", func(t *testing.T) {
		flows := []oauthFlowInit{stubInitFlow("device", nil, idpRejects), stubInit("pkce", nil)}

		unreachable := func(context.Context) (*Auth, func(), error) {
			return nil, nil, errors.New("connect to management: connection refused")
		}

		flow, err := oauthFlowWithFallback(a, nil, flows, "", unreachable)
		require.NoError(t, err)

		_, err = flow.RequestAuthInfo(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status 404", "the IdP error must survive a failed fallback")
		assert.Equal(t, "device", activeStub(t, flow).name, "a failed fallback must not swap the flow")
	})

	t.Run("does not swap flows on an unrelated failure", func(t *testing.T) {
		flows := []oauthFlowInit{
			stubInitFlow("device", nil, errors.New("timeout talking to the IdP")),
			stubInit("pkce", nil),
		}

		flow, err := oauthFlowWithFallback(a, nil, flows, "", stubAuthFactory(a))
		require.NoError(t, err)

		_, err = flow.RequestAuthInfo(context.Background())
		require.Error(t, err)
		assert.Equal(t, "device", activeStub(t, flow).name, "the preferred flow must stay active")
	})
}

// TestForcedDeviceFlowHasNoFallback covers Android TV and tvOS: a browserless device must get the
// device code error rather than a PKCE flow it can never complete.
func TestForcedDeviceFlowHasNoFallback(t *testing.T) {
	mgmURL, err := url.Parse("https://api.netbird.io:443")
	require.NoError(t, err)
	a := &Auth{mgmURL: mgmURL}

	notFound := status.Error(codes.NotFound, "no device authorization flow information available")

	t.Run("no wrapper when the device flow works", func(t *testing.T) {
		// flowOrder(force) yields this single-entry list, see TestFlowOrder
		forced := []oauthFlowInit{stubInit("device", nil)}

		flow, err := oauthFlowWithFallback(a, nil, forced, "", stubAuthFactory(a))
		require.NoError(t, err)

		_, wrapped := flow.(*fallbackFlow)
		assert.False(t, wrapped, "nothing may swap the flow later on a browserless device")
	})

	t.Run("reports the device flow error instead of falling back", func(t *testing.T) {
		forced := []oauthFlowInit{stubInit("device", notFound)}

		_, err := oauthFlowWithFallback(a, nil, forced, "", stubAuthFactory(a))
		require.Error(t, err)
		assert.True(t, IsSSOUnavailable(err), "the caller must see that SSO is unavailable here")
		assert.NotContains(t, err.Error(), "pkce", "the message must not name a flow that was never attempted")
	})
}

// The fallback only starts for answers that mean the IdP does not serve the device grant, so
// the status and OAuth error code combinations are what decide whether a login falls back.
func TestDeviceGrantUnsupported(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"endpoint not routed", http.StatusNotFound, "", true},
		{"method not allowed", http.StatusMethodNotAllowed, "", true},
		{"not implemented", http.StatusNotImplemented, "", true},
		{"grant disabled for the client", http.StatusBadRequest, `{"error":"unauthorized_client"}`, true},
		{"grant type unsupported", http.StatusBadRequest, `{"error":"unsupported_grant_type"}`, true},
		{"unauthorized with an unsupported grant", http.StatusUnauthorized, `{"error":"unsupported_grant_type"}`, true},
		{"request-specific failure", http.StatusBadRequest, `{"error":"invalid_request"}`, false},
		{"unparseable body", http.StatusBadRequest, `<html>bad request</html>`, false},
		{"empty body", http.StatusForbidden, "", false},
		{"transient server error", http.StatusInternalServerError, `{"error":"unsupported_grant_type"}`, false},
		{"rate limited", http.StatusTooManyRequests, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, deviceGrantUnsupported(tt.status, []byte(tt.body)))
		})
	}
}

// promptForcerStub is a stub flow that, like the PKCE flow, can be told to prompt for the account.
type promptForcerStub struct {
	*stubFlow
	forced bool
}

func (p *promptForcerStub) ForceAccountPrompt() { p.forced = true }

// Wrapping the PKCE flow in the fallback must not hide that it can force the account prompt:
// the retry for a wrong-account answer depends on it.
func TestRetryFlowForAccountThroughFallback(t *testing.T) {
	t.Run("forwards to a flow that can ask and keeps the wrapper", func(t *testing.T) {
		pkce := &promptForcerStub{stubFlow: &stubFlow{name: "pkce"}}
		wrapped := &fallbackFlow{active: pkce, remaining: []oauthFlowInit{stubInit("device", nil)}}

		retry := RetryFlowForAccount(wrapped)

		assert.Same(t, wrapped, retry, "the retry must stay behind the wrapper so it can still fall back")
		assert.True(t, pkce.forced, "the active flow must be asked to prompt for the account")
	})

	t.Run("returns nil when the active flow cannot ask", func(t *testing.T) {
		wrapped := &fallbackFlow{active: &stubFlow{name: "device"}}

		assert.Nil(t, RetryFlowForAccount(wrapped), "a flow without a prompt parameter cannot retry")
	})
}

func TestUnavailableFlows(t *testing.T) {
	assert.Equal(t, "the device code flow is not available", unavailableFlows([]string{"device code flow"}))
	assert.Equal(t,
		"neither the pkce authorization flow nor the device code flow is available",
		unavailableFlows([]string{"pkce authorization flow", "device code flow"}))
}

// TestFallbackFlowSetLoginHint covers the Android SDK's pattern: it sets the login hint after the
// flow is built, through a type assertion that the wrapper must satisfy.
func TestFallbackFlowSetLoginHint(t *testing.T) {
	mgmURL, err := url.Parse("https://api.netbird.io:443")
	require.NoError(t, err)
	a := &Auth{mgmURL: mgmURL}

	idpRejects := fmt.Errorf("%w: request device code returned status 404", errFlowNotConfigured)
	flows := []oauthFlowInit{stubInitFlow("device", nil, idpRejects), stubInit("pkce", nil)}

	flow, err := oauthFlowWithFallback(a, nil, flows, "", stubAuthFactory(a))
	require.NoError(t, err)

	setter, ok := flow.(loginHintSetter)
	require.True(t, ok, "the wrapper must accept a login hint like the concrete flows do")
	setter.SetLoginHint("user@example.com")
	assert.Equal(t, "user@example.com", activeStub(t, flow).hint, "the active flow must get the hint")

	// the device flow is rejected by the IdP here, so the hint has to survive into the fallback
	_, err = flow.RequestAuthInfo(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "pkce", activeStub(t, flow).name)
	assert.Equal(t, "user@example.com", activeStub(t, flow).hint, "the fallback flow must get the hint too")
}

func TestWithSetupKeyAdvice(t *testing.T) {
	other := errors.New("connection refused")
	assert.Equal(t, other, WithSetupKeyAdvice(other), "only an SSO-unavailable error gets advice")

	advised := WithSetupKeyAdvice(&ssoUnavailableError{msg: "no SSO provider configured"})
	assert.Contains(t, advised.Error(), "no SSO provider configured", "the original message must survive")
	assert.Contains(t, advised.Error(), "setup key")
	// a setup key cannot re-enrol a peer whose SSO session expired, and the login paths cannot
	// tell that peer apart from an unregistered one, so the advice must state its condition
	assert.Contains(t, advised.Error(), "not enrolled yet")
	assert.True(t, IsSSOUnavailable(advised), "advice must keep the error classifiable")
}

func flowNames(flows []oauthFlowInit) []string {
	names := make([]string, 0, len(flows))
	for _, f := range flows {
		names = append(names, f.name)
	}
	return names
}

func TestFlowOrder(t *testing.T) {
	const pkce, device = "pkce authorization flow", "device code flow"

	assert.Equal(t, []string{pkce, device}, flowNames(flowOrder(false, true, false)),
		"a device with a browser tries PKCE first and keeps the device code flow as a fallback")

	// only a unix host without a graphical session lacks a browser; the other platforms have one
	headless := []string{pkce, device}
	if runtime.GOOS == "linux" || runtime.GOOS == "freebsd" {
		headless = []string{device, pkce}
	}
	assert.Equal(t, headless, flowNames(flowOrder(false, false, false)), "on %s", runtime.GOOS)

	// Android TV and tvOS have no browser, so PKCE cannot complete there even from another
	// device: the redirect must reach the loopback listener of the device being enrolled.
	assert.Equal(t, []string{device}, flowNames(flowOrder(true, false, false)),
		"a forced device code flow must not fall back to PKCE")
	assert.Equal(t, []string{device}, flowNames(flowOrder(true, true, false)),
		"force wins over a reported graphical session")
}

func TestPreferDeviceFlow(t *testing.T) {
	isUnix := runtime.GOOS == "linux" || runtime.GOOS == "freebsd"

	assert.Equal(t, isUnix, preferDeviceFlow(false), "headless unix hosts prefer the device flow")
	assert.False(t, preferDeviceFlow(true), "clients with a graphical session prefer PKCE")
}
