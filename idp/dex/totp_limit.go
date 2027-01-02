package dex

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/netbirdio/dex/storage"
)

const (
	totpPathSuffix = "/mfa/totp"

	maxTOTPAttempts = 5
	totpRetryAfter  = 15 * time.Minute
)

type totpUser struct {
	userID      string
	connectorID string
}

type totpAttempts struct {
	count   int
	expires time.Time
}

// totpLimiter counts the one-time codes a user entered since the last valid one. After
// maxTOTPAttempts the user has to wait for totpRetryAfter, in every sign-in. A count that
// didn't change for as long is dropped as well.
type totpLimiter struct {
	mu       sync.Mutex
	attempts map[totpUser]totpAttempts
}

func newTOTPLimiter() *totpLimiter {
	return &totpLimiter{attempts: make(map[totpUser]totpAttempts)}
}

// take counts an attempt before its code is checked, so that parallel requests can't exceed
// the limit. It returns the attempts that are left after this one. When there was none to
// take, it returns how long the user has to wait.
func (l *totpLimiter) take(user totpUser) (left int, wait time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	for key, entry := range l.attempts {
		if !now.Before(entry.expires) {
			delete(l.attempts, key)
		}
	}

	entry := l.attempts[user]
	if entry.count >= maxTOTPAttempts {
		return 0, entry.expires.Sub(now), false
	}
	l.attempts[user] = totpAttempts{count: entry.count + 1, expires: now.Add(totpRetryAfter)}
	return maxTOTPAttempts - entry.count - 1, 0, true
}

// blocked reports whether the user has no attempt left.
func (l *totpLimiter) blocked(user totpUser) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.attempts[user].count >= maxTOTPAttempts
}

func (l *totpLimiter) reset(user totpUser) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, user)
}

// limitTOTPAttempts passes requests to next, except one-time codes of users without attempts left.
func (p *Provider) limitTOTPAttempts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, totpPathSuffix) || r.FormValue("totp") == "" {
			next.ServeHTTP(w, r)
			return
		}

		authReq, err := p.storage.GetAuthRequest(r.Context(), r.FormValue("req"))
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			p.logger.ErrorContext(r.Context(), "failed to get auth request", "err", err)
			http.Error(w, "The code can't be checked right now. Try again later.", http.StatusInternalServerError)
			return
		}
		// Dex redirects a sign-in that passed the step before, without checking the code.
		if err != nil || !authReq.LoggedIn || authReq.MFAValidated {
			next.ServeHTTP(w, r)
			return
		}

		user := totpUser{userID: authReq.Claims.UserID, connectorID: authReq.ConnectorID}
		left, wait, ok := p.totpLimiter.take(user)
		if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			http.Error(w, "Too many invalid codes. Wait 15 minutes and try again.", http.StatusTooManyRequests)
			return
		}

		recorder := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(recorder, r)
		// Dex shows the page again after an invalid code and redirects after a valid one.
		if recorder.status == http.StatusSeeOther {
			p.totpLimiter.reset(user)
			return
		}
		// A valid code in a parallel request may have reset the count in the meantime.
		if left == 0 && p.totpLimiter.blocked(user) {
			p.logger.WarnContext(r.Context(), "too many invalid one-time codes, user has to wait",
				"user_id", user.userID, "connector_id", user.connectorID, "wait", totpRetryAfter)
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

// WriteHeader records the status and passes it on.
func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}
