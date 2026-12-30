package auth

import (
	"errors"
	"math"
	"mime"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/proxy/auth"
	"github.com/netbirdio/netbird/proxy/internal/proxy"
	"github.com/netbirdio/netbird/proxy/internal/ratelimit"
)

var errCredentialClientIP = errors.New("invalid client address")

type credentialLimitError struct {
	retryAfter time.Duration
	// bySource reports that the source's own block or failure budget caused
	// the refusal, so it counts as that source's miss.
	bySource bool
}

func (e *credentialLimitError) Error() string {
	return "too many authentication attempts"
}

// credentialFormValue returns a PIN or password field from a URL-encoded POST
// body. Any other encoding is not a credential submission: AppSec can only
// redact URL-encoded bodies, so accepting multipart here would mirror the
// credential to the engine in the clear.
func credentialFormValue(r *http.Request, field string) string {
	if r.Method != http.MethodPost {
		return ""
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		return ""
	}
	return r.PostFormValue(field)
}

func (mw *Middleware) authenticateScheme(r *http.Request, config DomainConfig, scheme Scheme) (string, string, error) {
	method := scheme.Type()
	if (method != auth.MethodPIN && method != auth.MethodPassword) || !wasCredentialSubmitted(r, method) {
		return scheme.Authenticate(r)
	}
	key, ok := mw.credentialKey(r, config)
	if !ok {
		return "", "", errCredentialClientIP
	}
	source, retry, bySource := mw.credentials.begin(key)
	if retry > 0 {
		return "", "", &credentialLimitError{retryAfter: retry, bySource: bySource}
	}
	token, prompt, err := scheme.Authenticate(r)
	outcome := credentialUnavailable
	if err == nil {
		outcome = credentialRejected
		if token != "" {
			outcome = credentialAccepted
		}
	}
	mw.credentials.finish(source, outcome)
	return token, prompt, err
}

// credentialKey identifies the requesting source for config's service. It
// reports false when the client address cannot be resolved.
func (mw *Middleware) credentialKey(r *http.Request, config DomainConfig) (credentialSourceKey, bool) {
	source := ratelimit.SourcePrefix(mw.resolveClientIP(r))
	if !source.IsValid() {
		return credentialSourceKey{}, false
	}
	return credentialSourceKey{
		service: credentialServiceKey{accountID: config.AccountID, serviceID: config.ServiceID},
		source:  source,
	}, true
}

func credentialRetryAfter(err error) time.Duration {
	var limitErr *credentialLimitError
	if errors.As(err, &limitErr) {
		return limitErr.retryAfter
	}
	s := status.Convert(err)
	if s.Code() != codes.ResourceExhausted {
		return 0
	}
	for _, detail := range s.Details() {
		if info, ok := detail.(*errdetails.RetryInfo); ok && info.RetryDelay != nil && info.RetryDelay.CheckValid() == nil {
			if delay := info.RetryDelay.AsDuration(); delay > 0 {
				return delay
			}
		}
	}
	return credentialCheckInterval
}

func (mw *Middleware) writeAuthenticationError(w http.ResponseWriter, r *http.Request, method auth.Method, err error) {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetAuthMethod(method.String())
	}
	if retry := credentialRetryAfter(err); retry > 0 {
		var limitErr *credentialLimitError
		if errors.As(err, &limitErr) && limitErr.bySource {
			ratelimit.MarkMiss(r.Context(), ratelimit.MissAuthThrottled)
		}
		writeTooManyAttempts(w, retry)
		return
	}
	if errors.Is(err, errCredentialClientIP) {
		http.Error(w, "invalid client address", http.StatusBadRequest)
		return
	}
	mw.logger.WithField("scheme", method.String()).Warnf("authentication infrastructure error: %v", err)
	http.Error(w, "authentication service unavailable", http.StatusBadGateway)
}

func writeTooManyAttempts(w http.ResponseWriter, retry time.Duration) {
	// RFC 6585 section 4 forbids caching 429 responses.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(retry.Seconds())), 10))
	http.Error(w, "too many authentication attempts; try again later", http.StatusTooManyRequests)
}
