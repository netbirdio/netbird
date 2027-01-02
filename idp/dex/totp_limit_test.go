package dex

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/netbirdio/dex/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testTOTPAuthenticator = "test-totp"
	testLoginPassword     = "TestPass123!"
)

func newTOTPTestServer(t *testing.T) (*Provider, *httptest.Server) {
	t.Helper()
	t.Setenv("DEX_SESSIONS_ENABLED", "true")

	server := httptest.NewUnstartedServer(nil)
	issuer := "http://" + server.Listener.Addr().String() + "/oauth2"

	provider, err := NewProviderFromYAML(context.Background(), &YAMLConfig{
		Issuer:           issuer,
		Storage:          Storage{Type: "sqlite3", Config: map[string]interface{}{"file": filepath.Join(t.TempDir(), "dex.db")}},
		OAuth2:           OAuth2{SkipApprovalScreen: true},
		EnablePasswordDB: true,
		StaticClients: []storage.Client{{
			ID:           "test-client",
			Name:         "Test",
			Public:       true,
			RedirectURIs: []string{"http://localhost/callback"},
			MFAChain:     []string{testTOTPAuthenticator},
		}},
		Sessions: &Sessions{},
		MFA: MFAConfig{Authenticators: []MFAAuthenticator{{
			ID:     testTOTPAuthenticator,
			Type:   "TOTP",
			Config: map[string]interface{}{"issuer": "Test"},
		}}},
	})
	require.NoError(t, err)
	// Stop leaves the storage of a provider that wasn't started open.
	t.Cleanup(func() { _ = provider.Storage().Close() })

	server.Config.Handler = provider.Handler()
	server.Start()
	t.Cleanup(server.Close)
	return provider, server
}

type totpSignIn struct {
	client  *http.Client
	pageURL string
}

// startTOTPSignIn signs in with the password and stops at the page that asks for the code.
func startTOTPSignIn(t *testing.T, server *httptest.Server, email string) totpSignIn {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := &http.Client{Jar: jar}

	query := url.Values{
		"client_id":     {"test-client"},
		"redirect_uri":  {"http://localhost/callback"},
		"response_type": {"code"},
		"scope":         {"openid"},
		"state":         {"test"},
	}
	loginPage, err := client.Get(server.URL + "/oauth2/auth/local?" + query.Encode())
	require.NoError(t, err)
	defer loginPage.Body.Close()
	require.Equal(t, http.StatusOK, loginPage.StatusCode)

	codePage, err := client.PostForm(loginPage.Request.URL.String(), url.Values{"login": {email}, "password": {testLoginPassword}})
	require.NoError(t, err)
	defer codePage.Body.Close()
	require.Equal(t, http.StatusOK, codePage.StatusCode)
	require.True(t, strings.HasSuffix(codePage.Request.URL.Path, totpPathSuffix), "got %s", codePage.Request.URL)

	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return totpSignIn{client: client, pageURL: codePage.Request.URL.String()}
}

type totpAnswer struct {
	status     int
	retryAfter string
}

func (s totpSignIn) enter(t *testing.T, code string) totpAnswer {
	t.Helper()
	response, err := s.client.PostForm(s.pageURL, url.Values{"totp": {code}})
	if !assert.NoError(t, err) {
		return totpAnswer{}
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	assert.NoError(t, err)
	return totpAnswer{status: response.StatusCode, retryAfter: response.Header.Get("Retry-After")}
}

func createTOTPUser(t *testing.T, provider *Provider, email string) (rawUserID string) {
	t.Helper()
	encodedID, err := provider.CreateUser(context.Background(), email, email, testLoginPassword)
	require.NoError(t, err)
	rawUserID, _, err = DecodeDexUserID(encodedID)
	require.NoError(t, err)
	return rawUserID
}

func currentTOTPCode(t *testing.T, provider *Provider, rawUserID string) string {
	t.Helper()
	identity, err := provider.Storage().GetUserIdentity(context.Background(), rawUserID, LocalConnectorID)
	require.NoError(t, err)
	keyURL, err := url.Parse(identity.MFASecrets[testTOTPAuthenticator].Secret)
	require.NoError(t, err)
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(keyURL.Query().Get("secret"))
	require.NoError(t, err)

	// RFC 6238 with the defaults: SHA-1, 30 seconds and six digits.
	mac := hmac.New(sha1.New, key)
	require.NoError(t, binary.Write(mac, binary.BigEndian, time.Now().Unix()/30))
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1_000_000)
}

// "invalid" is never a valid code, unlike six digits.
const invalidTOTPCode = "invalid"

func TestTOTPAttemptsAreLimitedPerUser(t *testing.T) {
	provider, server := newTOTPTestServer(t)
	userID := createTOTPUser(t, provider, "user@example.com")
	otherID := createTOTPUser(t, provider, "other@example.com")

	signIn := startTOTPSignIn(t, server, "user@example.com")
	for range maxTOTPAttempts {
		require.Equal(t, http.StatusUnauthorized, signIn.enter(t, invalidTOTPCode).status, "the page is shown again")
	}

	refused := signIn.enter(t, currentTOTPCode(t, provider, userID))
	assert.Equal(t, http.StatusTooManyRequests, refused.status, "a valid code has to wait too")
	assert.NotEmpty(t, refused.retryAfter)

	again := startTOTPSignIn(t, server, "user@example.com")
	assert.Equal(t, http.StatusTooManyRequests, again.enter(t, currentTOTPCode(t, provider, userID)).status, "a new sign-in doesn't reset the count")

	other := startTOTPSignIn(t, server, "other@example.com")
	assert.Equal(t, http.StatusSeeOther, other.enter(t, currentTOTPCode(t, provider, otherID)).status, "other users can sign in")
}

func TestValidTOTPCodeResetsAttempts(t *testing.T) {
	provider, server := newTOTPTestServer(t)
	userID := createTOTPUser(t, provider, "user@example.com")

	for range 2 {
		signIn := startTOTPSignIn(t, server, "user@example.com")
		for range maxTOTPAttempts - 1 {
			require.Equal(t, http.StatusUnauthorized, signIn.enter(t, invalidTOTPCode).status)
		}
		require.Equal(t, http.StatusSeeOther, signIn.enter(t, currentTOTPCode(t, provider, userID)).status)
	}
}

func TestParallelTOTPAttemptsAreLimited(t *testing.T) {
	provider, server := newTOTPTestServer(t)
	createTOTPUser(t, provider, "user@example.com")
	signIn := startTOTPSignIn(t, server, "user@example.com")

	var checked, refused atomic.Int32
	var wg sync.WaitGroup
	for range 4 * maxTOTPAttempts {
		wg.Go(func() {
			switch status := signIn.enter(t, invalidTOTPCode).status; status {
			case http.StatusUnauthorized:
				checked.Add(1)
			case http.StatusTooManyRequests:
				refused.Add(1)
			default:
				assert.Fail(t, "unexpected answer", "status %d", status)
			}
		})
	}
	wg.Wait()
	assert.EqualValues(t, maxTOTPAttempts, checked.Load(), "codes that were checked")
	assert.EqualValues(t, 3*maxTOTPAttempts, refused.Load(), "codes that were refused")
}

func TestOnlyCheckedTOTPCodesCount(t *testing.T) {
	provider, server := newTOTPTestServer(t)
	userID := createTOTPUser(t, provider, "user@example.com")

	finished := startTOTPSignIn(t, server, "user@example.com")
	require.Equal(t, http.StatusSeeOther, finished.enter(t, currentTOTPCode(t, provider, userID)).status)

	signIn := startTOTPSignIn(t, server, "user@example.com")
	for range maxTOTPAttempts {
		require.Equal(t, http.StatusUnauthorized, signIn.enter(t, "").status, "an empty form doesn't count")
	}
	for range maxTOTPAttempts {
		require.Equal(t, http.StatusUnauthorized, signIn.enter(t, invalidTOTPCode).status)
	}

	// The first sign-in passed the step already, so Dex redirects it without checking the code.
	require.Equal(t, http.StatusSeeOther, finished.enter(t, invalidTOTPCode).status)
	assert.Equal(t, http.StatusTooManyRequests, signIn.enter(t, invalidTOTPCode).status, "the count stays")
}

func TestBlockedTOTPUserIsLoggedOnce(t *testing.T) {
	provider, server := newTOTPTestServer(t)
	userID := createTOTPUser(t, provider, "user@example.com")
	var logs bytes.Buffer
	provider.logger = slog.New(slog.NewTextHandler(&logs, nil))
	signIn := startTOTPSignIn(t, server, "user@example.com")

	// A valid code in time leaves nothing to report.
	for range maxTOTPAttempts - 1 {
		require.Equal(t, http.StatusUnauthorized, signIn.enter(t, invalidTOTPCode).status)
	}
	require.Equal(t, http.StatusSeeOther, signIn.enter(t, currentTOTPCode(t, provider, userID)).status)
	assert.Empty(t, logs.String(), "the last attempt was valid")

	signIn = startTOTPSignIn(t, server, "user@example.com")
	for range maxTOTPAttempts {
		require.Equal(t, http.StatusUnauthorized, signIn.enter(t, invalidTOTPCode).status)
	}
	require.Equal(t, http.StatusTooManyRequests, signIn.enter(t, invalidTOTPCode).status)
	server.Close()

	assert.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), "refused codes don't add warnings: %s", logs.String())
	assert.Contains(t, logs.String(), "user_id="+userID, "the warning names the user")
}

func TestTOTPUserIsNotLoggedAfterParallelReset(t *testing.T) {
	provider, _ := newTOTPTestServer(t)
	var logs bytes.Buffer
	provider.logger = slog.New(slog.NewTextHandler(&logs, nil))
	user := totpUser{userID: "user", connectorID: LocalConnectorID}
	require.NoError(t, provider.Storage().CreateAuthRequest(context.Background(), storage.AuthRequest{
		ID:          "sign-in",
		LoggedIn:    true,
		Claims:      storage.Claims{UserID: user.userID},
		ConnectorID: user.connectorID,
		Expiry:      time.Now().Add(time.Hour),
	}))
	for range maxTOTPAttempts - 1 {
		_, _, ok := provider.totpLimiter.take(user)
		require.True(t, ok)
	}

	// The last attempt is invalid, but a valid code of another request is accepted before it ends.
	handler := provider.limitTOTPAttempts(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		require.True(t, provider.totpLimiter.blocked(user), "the last attempt was taken")
		provider.totpLimiter.reset(user)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/oauth2"+totpPathSuffix+"?req=sign-in&totp="+invalidTOTPCode, nil))

	require.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Empty(t, logs.String(), "the user can enter codes again")
}

func TestTOTPLimiterExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limiter := newTOTPLimiter()
		user := totpUser{userID: "user", connectorID: LocalConnectorID}
		for range maxTOTPAttempts {
			_, _, ok := limiter.take(user)
			require.True(t, ok)
		}

		time.Sleep(totpRetryAfter - time.Minute)
		_, wait, ok := limiter.take(user)
		require.False(t, ok)
		assert.Equal(t, time.Minute, wait, "refused attempts don't extend the wait")

		time.Sleep(time.Minute)
		_, _, ok = limiter.take(user)
		assert.True(t, ok)

		time.Sleep(totpRetryAfter)
		limiter.take(totpUser{userID: "other", connectorID: LocalConnectorID})
		assert.Len(t, limiter.attempts, 1, "expired entries are removed")
	})
}
