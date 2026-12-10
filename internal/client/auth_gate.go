package client

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

// ErrAuthBackoff is returned (wrapped) for requests skipped while the
// control plane is rejecting this agent.
var ErrAuthBackoff = errors.New("agent auth backoff")

const (
	gateBaseDelay    = 30 * time.Second
	gateMaxDelay     = 15 * time.Minute
	gateDefaultRetry = 60 * time.Second
	gateBlockedDelay = time.Hour

	codeAuthThrottled = "AGENT_AUTH_THROTTLED"
	codeAgentBlocked  = "AGENT_BLOCKED"

	gateStateRejected  = "rejected"
	gateStateThrottled = "throttled"
	gateStateBlocked   = "blocked"
)

// authGate is a client-wide pause shared by every goroutine using the
// Client (poller, heartbeat, log forwarders). While the server answers
// with a revoked-token 401, an auth throttle or a block, no request is
// sent until the gate reopens.
type authGate struct {
	mu          sync.Mutex
	until       time.Time
	failures    int
	state       string // "", "rejected", "throttled" or "blocked"
	lastMessage string // last message logged, to log only on change
	now         func() time.Time
}

func newAuthGate() *authGate {
	return &authGate{now: time.Now}
}

// check returns an error wrapping ErrAuthBackoff while the gate is closed.
func (g *authGate) check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if now.Before(g.until) {
		return fmt.Errorf("%w: next attempt in %s", ErrAuthBackoff, g.until.Sub(now).Round(time.Second))
	}
	return nil
}

// observe records the outcome of a request that was actually sent. A nil
// err means a 2xx response.
func (g *authGate) observe(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if err == nil {
		if g.state != "" {
			log.Printf("Control plane accepted the agent again; resuming.")
		}
		g.failures = 0
		g.until = time.Time{}
		g.state = ""
		g.lastMessage = ""
		return
	}

	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		return
	}

	var (
		delay time.Duration
		state string
	)
	switch {
	case httpErr.StatusCode == http.StatusUnauthorized:
		g.failures++
		delay = unauthorizedDelay(g.failures)
		state = gateStateRejected
	case httpErr.StatusCode == http.StatusTooManyRequests && httpErr.Code == codeAuthThrottled:
		delay = httpErr.RetryAfter
		if delay <= 0 {
			delay = gateDefaultRetry
		}
		delay = min(max(delay, gateBaseDelay), gateMaxDelay)
		state = gateStateThrottled
	case httpErr.StatusCode == http.StatusForbidden && httpErr.Code == codeAgentBlocked:
		delay = gateBlockedDelay
		state = gateStateBlocked
	default:
		return
	}

	g.until = g.now().Add(delay)

	message := httpErr.serverMessage
	if message == "" {
		message = httpErr.Message
	}
	if state != g.state || message != g.lastMessage {
		log.Printf("Control plane rejected the agent (HTTP %d %s); pausing all requests for %s. Server said: %s", httpErr.StatusCode, httpErr.Code, delay, message)
	}
	g.state = state
	g.lastMessage = message
}

// unauthorizedDelay is 30s doubling per consecutive 401, capped at 15m.
func unauthorizedDelay(failures int) time.Duration {
	delay := gateBaseDelay
	for i := 1; i < failures && delay < gateMaxDelay; i++ {
		delay *= 2
	}
	return min(delay, gateMaxDelay)
}
