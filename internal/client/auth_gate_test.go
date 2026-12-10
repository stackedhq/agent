package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gateFixture is a client against an httptest server whose response is
// swapped per test, with a fake clock on the auth gate.
type gateFixture struct {
	c        *Client
	requests atomic.Int32
	now      time.Time
	respond  func(w http.ResponseWriter, r *http.Request)
}

func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	f := &gateFixture{now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		f.respond(w, r)
	}))
	t.Cleanup(srv.Close)
	f.c = New(srv.URL, "stk_x")
	f.c.gate.now = func() time.Time { return f.now }
	return f
}

func (f *gateFixture) advance(d time.Duration) { f.now = f.now.Add(d) }

// gateDelay is how long the gate is still closed.
func (f *gateFixture) gateDelay() time.Duration { return f.c.gate.until.Sub(f.now) }

func respondJSON(status int, body string, headers map[string]string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

const unauthorizedBody = `{"success":false,"message":"Invalid token","code":"UNAUTHORIZED"}`

func TestGate401SendsOneRequestThenBacksOff(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusUnauthorized, unauthorizedBody, nil)

	if _, err := f.c.PollOperations(); err == nil {
		t.Fatal("want error on 401")
	}
	if got := f.requests.Load(); got != 1 {
		t.Fatalf("requests after 401 = %d, want 1 (no in-tick retries)", got)
	}

	f.advance(10 * time.Second)
	_, err := f.c.PollOperations()
	if !errors.Is(err, ErrAuthBackoff) {
		t.Fatalf("err = %v, want ErrAuthBackoff", err)
	}
	if got := f.requests.Load(); got != 1 {
		t.Fatalf("requests during backoff = %d, want 1", got)
	}

	f.advance(21 * time.Second)
	_, _ = f.c.PollOperations()
	if got := f.requests.Load(); got != 2 {
		t.Fatalf("requests after backoff = %d, want 2", got)
	}
}

func TestGate401ErrorCountsRealAttempts(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusUnauthorized, unauthorizedBody, nil)

	_, err := f.c.PollOperations()
	if err == nil || !strings.HasPrefix(err.Error(), "after 1 attempt(s)") {
		t.Fatalf("err = %v, want it to start with %q", err, "after 1 attempt(s)")
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.Code != "UNAUTHORIZED" {
		t.Fatalf("err = %v, want HTTPError with Code UNAUTHORIZED", err)
	}
}

func TestGateExponentialBackoff(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusUnauthorized, unauthorizedBody, nil)

	want := []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
	for i, d := range want {
		_, _ = f.c.PollOperations()
		if got := f.gateDelay(); got != d {
			t.Fatalf("failure %d: gate = %s, want %s", i+1, got, d)
		}
		f.advance(d)
	}

	for i := 0; i < 20; i++ {
		_, _ = f.c.PollOperations()
		got := f.gateDelay()
		if got > 15*time.Minute {
			t.Fatalf("gate = %s, want at most 15m", got)
		}
		f.advance(got)
	}
	_, _ = f.c.PollOperations()
	if got := f.gateDelay(); got != 15*time.Minute {
		t.Fatalf("gate after many failures = %s, want 15m", got)
	}
}

func TestGateThrottledHonoursRetryAfterWithFloor(t *testing.T) {
	for _, tc := range []struct {
		retryAfter int
		want       time.Duration
	}{
		{120, 120 * time.Second},
		{5, 30 * time.Second},
		{100000, 15 * time.Minute},
	} {
		f := newGateFixture(t)
		f.respond = respondJSON(http.StatusTooManyRequests,
			`{"success":false,"message":"Too many failed auths","code":"AGENT_AUTH_THROTTLED"}`,
			map[string]string{"Retry-After": strconv.Itoa(tc.retryAfter)})

		_, _ = f.c.PollOperations()
		if got := f.requests.Load(); got != 1 {
			t.Fatalf("Retry-After %d: requests = %d, want 1", tc.retryAfter, got)
		}
		if got := f.gateDelay(); got != tc.want {
			t.Fatalf("Retry-After %d: gate = %s, want %s", tc.retryAfter, got, tc.want)
		}
	}
}

func TestGateThrottledWithoutRetryAfterUsesDefault(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusTooManyRequests, `{"code":"AGENT_AUTH_THROTTLED"}`, nil)
	_, _ = f.c.PollOperations()
	if got := f.gateDelay(); got != 60*time.Second {
		t.Fatalf("gate = %s, want 60s", got)
	}
}

func TestGateBlockedPausesForAnHour(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusForbidden,
		`{"success":false,"message":"Agent blocked. Uninstall it or email hello@stacked.rest with block ID abc.","code":"AGENT_BLOCKED"}`, nil)

	_, _ = f.c.PollOperations()
	if got := f.requests.Load(); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
	if got := f.gateDelay(); got != time.Hour {
		t.Fatalf("gate = %s, want 1h", got)
	}
	if f.c.gate.state != gateStateBlocked {
		t.Fatalf("state = %q, want %q", f.c.gate.state, gateStateBlocked)
	}

	f.advance(59 * time.Minute)
	if _, err := f.c.PollOperations(); !errors.Is(err, ErrAuthBackoff) {
		t.Fatalf("err = %v, want ErrAuthBackoff", err)
	}
	f.advance(2 * time.Minute)
	_, _ = f.c.PollOperations()
	if got := f.requests.Load(); got != 2 {
		t.Fatalf("requests after the hour = %d, want 2", got)
	}
}

func TestGateIgnoresOtherRateLimitsAndForbidden(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"rate limited", http.StatusTooManyRequests, `{"code":"RATE_LIMITED","message":"slow down"}`},
		{"other 429", http.StatusTooManyRequests, `not json`},
		{"other 403", http.StatusForbidden, `{"code":"FORBIDDEN"}`},
		{"404", http.StatusNotFound, `{"code":"NOT_FOUND"}`},
	} {
		f := newGateFixture(t)
		f.respond = respondJSON(tc.status, tc.body, map[string]string{"Retry-After": "120"})

		_, _ = f.c.PollOperations()
		_, err := f.c.PollOperations()
		if errors.Is(err, ErrAuthBackoff) {
			t.Fatalf("%s: gated, want untouched", tc.name)
		}
		if got := f.requests.Load(); got != 2 {
			t.Fatalf("%s: requests = %d, want 2 (one per call, no retry)", tc.name, got)
		}
		if f.c.gate.state != "" || !f.c.gate.until.IsZero() {
			t.Fatalf("%s: gate changed: %+v", tc.name, f.c.gate)
		}
	}
}

func TestGateRecoversOnSuccess(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusUnauthorized, unauthorizedBody, nil)

	_, _ = f.c.PollOperations()
	f.advance(31 * time.Second)
	_, _ = f.c.PollOperations() // second 401: gate is now 60s
	if got := f.gateDelay(); got != 60*time.Second {
		t.Fatalf("gate = %s, want 60s", got)
	}
	f.advance(61 * time.Second)

	f.respond = respondJSON(http.StatusOK, `{"data":[]}`, nil)
	if _, err := f.c.PollOperations(); err != nil {
		t.Fatalf("PollOperations after recovery: %v", err)
	}
	if g := f.c.gate; g.state != "" || g.failures != 0 || !g.until.IsZero() {
		t.Fatalf("gate not reset: %+v", g)
	}

	f.respond = respondJSON(http.StatusUnauthorized, unauthorizedBody, nil)
	_, _ = f.c.PollOperations()
	if got := f.gateDelay(); got != 30*time.Second {
		t.Fatalf("gate after recovery = %s, want 30s", got)
	}
}

func TestGateIsSharedAcrossEndpoints(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusUnauthorized, unauthorizedBody, nil)

	_, _ = f.c.PollOperations()
	err := f.c.Heartbeat(&HeartbeatRequest{})
	if !errors.Is(err, ErrAuthBackoff) {
		t.Fatalf("heartbeat err = %v, want ErrAuthBackoff", err)
	}
	if got := f.requests.Load(); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
}

func TestGate5xxStillRetriesAndDoesNotGate(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusServiceUnavailable, `{"code":"UNAVAILABLE"}`, nil)

	_, err := f.c.PollOperations()
	if err == nil {
		t.Fatal("want error on 503")
	}
	if got := f.requests.Load(); got != 3 {
		t.Fatalf("requests = %d, want 3", got)
	}
	if f.c.gate.state != "" || !f.c.gate.until.IsZero() {
		t.Fatalf("gate changed on 5xx: %+v", f.c.gate)
	}
	if errors.Is(err, ErrAuthBackoff) {
		t.Fatalf("5xx reported as auth backoff: %v", err)
	}
}

func TestSendsUserAgent(t *testing.T) {
	orig := UserAgent
	UserAgent = "stacked-agent/1.2.3"
	t.Cleanup(func() { UserAgent = orig })

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "stk_x").PollOperations(); err != nil {
		t.Fatalf("PollOperations: %v", err)
	}
	if got != "stacked-agent/1.2.3" {
		t.Fatalf("User-Agent = %q, want %q", got, "stacked-agent/1.2.3")
	}
}

func TestUnauthorizedDelayCurve(t *testing.T) {
	cases := map[int]time.Duration{
		1:    30 * time.Second,
		2:    time.Minute,
		3:    2 * time.Minute,
		6:    15 * time.Minute,
		7:    15 * time.Minute,
		1000: 15 * time.Minute,
	}
	for failures, want := range cases {
		if got := unauthorizedDelay(failures); got != want {
			t.Errorf("unauthorizedDelay(%d) = %s, want %s", failures, got, want)
		}
	}
}

func TestGateSendsOneRecoveryCheckWhenPauseEnds(t *testing.T) {
	f := newGateFixture(t)
	f.respond = respondJSON(http.StatusUnauthorized, unauthorizedBody, nil)
	_, _ = f.c.PollOperations()
	f.advance(31 * time.Second)

	// The recovery check is held at the server until every other caller
	// has tried; they must all be skipped, not sent.
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	// Registered after the fixture, so it runs before the server closes:
	// a failing assertion must not leave the held request hanging.
	t.Cleanup(unblock)
	inFlight := make(chan struct{})
	var held atomic.Bool
	f.respond = func(w http.ResponseWriter, r *http.Request) {
		// Hold only the first (recovery) request; anything else that gets
		// through is answered at once so the test fails instead of hanging.
		if held.CompareAndSwap(false, true) {
			close(inFlight)
			<-release
		}
		respondJSON(http.StatusUnauthorized, unauthorizedBody, nil)(w, r)
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.c.PollOperations()
		done <- err
	}()
	<-inFlight

	for i := 0; i < 5; i++ {
		err := f.c.Heartbeat(&HeartbeatRequest{})
		if !errors.Is(err, ErrAuthBackoff) {
			t.Fatalf("caller %d during recovery check: err = %v, want ErrAuthBackoff", i, err)
		}
	}
	unblock()
	<-done
	if got := f.requests.Load(); got != 2 {
		t.Fatalf("requests = %d, want 2 (first 401 + one recovery check)", got)
	}
	if got := f.gateDelay(); got != 60*time.Second {
		t.Fatalf("gate after failed recovery = %s, want 60s", got)
	}
}

func TestGateRecoveryCheckReleasedOnNetworkError(t *testing.T) {
	g := newAuthGate()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	ticket, _ := g.check()
	g.observe(ticket, &HTTPError{StatusCode: http.StatusUnauthorized})
	now = now.Add(31 * time.Second)

	probe, err := g.check()
	if err != nil || !probe.probe {
		t.Fatalf("first check after pause = %+v, %v; want the recovery check", probe, err)
	}
	g.observe(probe, errors.New("dial tcp: connection refused"))

	next, err := g.check()
	if err != nil || !next.probe {
		t.Fatalf("after a network error the next caller should be the recovery check, got %+v, %v", next, err)
	}
}

func TestGateIgnoresSuccessThatStartedBeforeRejection(t *testing.T) {
	g := newAuthGate()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }

	slow, _ := g.check() // e.g. a log upload that will finish late
	blocked, _ := g.check()
	g.observe(blocked, &HTTPError{StatusCode: http.StatusForbidden, Code: codeAgentBlocked})
	g.observe(slow, nil)

	if g.state != gateStateBlocked {
		t.Fatalf("state = %q, want blocked: a stale success must not reopen the gate", g.state)
	}
	if _, err := g.check(); !errors.Is(err, ErrAuthBackoff) {
		t.Fatalf("check after stale success: err = %v, want ErrAuthBackoff", err)
	}
}
