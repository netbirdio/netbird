package ratelimit

import (
	"context"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
)

type missKey struct{}

type missMarker struct {
	miss atomic.Pointer[Miss]
}

// MarkMiss flags the request carrying ctx as a probing signal. The request
// middleware counts it against the source once the request completes. It is a
// no-op when the limiter is off.
func MarkMiss(ctx context.Context, miss Miss) {
	if m, ok := ctx.Value(missKey{}).(*missMarker); ok {
		m.miss.Store(&miss)
	}
}

// HTTPOptions wires the request middleware to the proxy's request context.
type HTTPOptions struct {
	// ClientIP returns the resolved client address of a request.
	ClientIP func(*http.Request) netip.Addr
	// Exempt reports requests that skip the limiter, such as overlay traffic.
	Exempt func(*http.Request) bool
	// OnDecision is called for every failed check, including those observe
	// mode lets through, so the access log can record them.
	OnDecision func(*http.Request, Decision)
}

// Middleware refuses requests over the source's budgets with 429 and counts
// misses that inner handlers flag with MarkMiss. A nil limiter returns next.
func (l *Limiter) Middleware(next http.Handler, opts HTTPOptions) http.Handler {
	if l == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if opts.Exempt != nil && opts.Exempt(r) {
			next.ServeHTTP(w, r)
			return
		}
		addr := opts.ClientIP(r)
		d := l.AllowRequest(addr, requestHost(r))
		if d.Reason != "" && opts.OnDecision != nil {
			opts.OnDecision(r, d)
		}
		if !d.Allowed {
			writeTooManyRequests(w, d)
			return
		}

		// A request observe mode let through would never reach the inner
		// handlers when enforcing, so their misses are not counted for it.
		if d.Observed {
			next.ServeHTTP(w, r)
			return
		}
		marker := &missMarker{}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), missKey{}, marker)))
		if miss := marker.miss.Load(); miss != nil {
			l.RecordMiss(addr, *miss)
		}
	})
}

func requestHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func writeTooManyRequests(w http.ResponseWriter, d Decision) {
	h := w.Header()
	// RFC 6585 section 4 forbids caching 429 responses.
	h.Set("Cache-Control", "no-store")
	// Drop keep-alive so a refused source has to pay for a new connection,
	// which the connection gate also counts.
	h.Set("Connection", "close")
	if d.RetryAfter > 0 {
		h.Set("Retry-After", strconv.FormatInt(int64(math.Ceil(d.RetryAfter.Seconds())), 10))
	}
	http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
}
