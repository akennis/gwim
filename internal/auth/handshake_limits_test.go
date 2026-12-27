// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akennis/gwim/internal/contract"
	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

// continuingKerberosContext always asks for another leg, and reports its
// release on a channel, so a test can see it from another goroutine.
type continuingKerberosContext struct {
	released chan struct{}
}

func (c *continuingKerberosContext) Update(_, _ []byte) (bool, []byte, error) {
	return false, []byte("challenge"), nil
}
func (c *continuingKerberosContext) GetUsername() (string, error) { return "", errors.New("not done") }
func (c *continuingKerberosContext) PackageName() (string, error) { return "", errors.New("not done") }
func (c *continuingKerberosContext) Release() error {
	close(c.released)
	return nil
}

// continuingKerberosProvider starts a fresh continuingKerberosContext each
// time and keeps them all.
type continuingKerberosProvider struct {
	starts atomic.Int32
	ctxs   chan *continuingKerberosContext
}

func newContinuingKerberosProvider() *continuingKerberosProvider {
	return &continuingKerberosProvider{ctxs: make(chan *continuingKerberosContext, 100)}
}

func (p *continuingKerberosProvider) NewServerContext(*sspi.Credentials, uint32) serverContext {
	p.starts.Add(1)
	c := &continuingKerberosContext{released: make(chan struct{})}
	p.ctxs <- c
	return c
}

// recordAuthFailed returns handlers whose OnAuthFailed stores its error in
// *got.
func recordAuthFailed(got *error) AuthErrorHandlers {
	h := DefaultAuthErrorHandlers()
	inner := h.OnAuthFailed
	h.OnAuthFailed = func(w http.ResponseWriter, r *http.Request, err error) {
		*got = err
		inner(w, r, err)
	}
	return h
}

// In Kerberos mode a raw NTLM message is refused before SSPI sees it, so it
// cannot leave a half-finished NTLM context behind.
func TestKerberosAuthn_RefusesRawNTLMToken(t *testing.T) {
	kp := newContinuingKerberosProvider()
	var failed error
	h := testKerberosAuthn(kp, recordAuthFailed(&failed), ServerAuthOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a raw NTLM token got through")
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("NTLMSSP\x00\x01\x00\x00\x00", 1))
	if rr.Code != http.StatusUnauthorized || failed == nil {
		t.Fatalf("status %d, OnAuthFailed error %v; want 401 through OnAuthFailed", rr.Code, failed)
	}
	if n := kp.starts.Load(); n != 0 {
		t.Errorf("%d SSPI contexts started for a raw NTLM token, want 0", n)
	}
}

// Once MaxPendingHandshakes handshakes are kept, a new one that needs a
// second leg is refused and its context released; one already kept can
// still go on.
func TestKerberosAuthn_CapsPendingHandshakes(t *testing.T) {
	kp := newContinuingKerberosProvider()
	var failed error
	sessions := cache.New(time.Minute, time.Minute)
	h := negotiateAuthn(nil, kp, sessions, KerberosOnly, recordAuthFailed(&failed), ServerAuthOptions{MaxPendingHandshakes: 2})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	for id := uint64(1); id <= 2; id++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, negotiateRequest("first", id))
		if rr.Code != http.StatusUnauthorized || rr.Header().Get(wwwAuthenticate) == negotiate || failed != nil {
			t.Fatalf("conn %d: status %d, challenge %q, error %v; want a continuation", id, rr.Code, rr.Header().Get(wwwAuthenticate), failed)
		}
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("first", 3))
	if !errors.Is(failed, ErrTooManyHandshakes) || rr.Header().Get(wwwAuthenticate) != "" {
		t.Fatalf("third handshake: error %v, %s %q; want ErrTooManyHandshakes with no challenge", failed, wwwAuthenticate, rr.Header().Get(wwwAuthenticate))
	}
	if sessions.ItemCount() != 2 {
		t.Errorf("%d handshakes kept, want 2", sessions.ItemCount())
	}
	// The refused handshake's context is the third one started.
	<-kp.ctxs
	<-kp.ctxs
	select {
	case <-(<-kp.ctxs).released:
	default:
		t.Error("the refused handshake's context was not released")
	}

	// A handshake already kept is not counted again.
	failed = nil
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("second", 1))
	if failed != nil || rr.Code != http.StatusUnauthorized {
		t.Errorf("continuing a kept handshake: status %d, error %v; want another continuation", rr.Code, failed)
	}
}

func TestNtlmAuthn_CapsPendingHandshakes(t *testing.T) {
	refused := &mockNtlmServerContext{updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED}}
	np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{
		{updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED}},
		refused,
	}}
	var failed error
	authCache := cache.New(time.Minute, time.Minute)
	h := negotiateAuthn(nil, np, authCache, KerberosOrNTLM, recordAuthFailed(&failed), ServerAuthOptions{MaxPendingHandshakes: 1})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, ntlmRequest(1, "negotiate"))
	if failed != nil || rr.Header().Get(wwwAuthenticate) == ntlmScheme {
		t.Fatalf("first handshake: error %v, %s %q; want a challenge", failed, wwwAuthenticate, rr.Header().Get(wwwAuthenticate))
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, ntlmRequest(2, "negotiate"))
	if !errors.Is(failed, ErrTooManyHandshakes) {
		t.Fatalf("second handshake: error %v, want ErrTooManyHandshakes", failed)
	}
	if refused.releases != 1 {
		t.Errorf("refused handshake's context released %d times, want 1", refused.releases)
	}
	if authCache.ItemCount() != 1 {
		t.Errorf("%d handshakes kept, want 1", authCache.ItemCount())
	}
}

// A handshake left half finished is released as soon as its connection
// closes, not only when the cache expires it.
func TestKerberosAuthn_ReleasesHandshakeOnConnectionClose(t *testing.T) {
	kp := newContinuingKerberosProvider()
	// Long expiry: only the connection closing can release the context in
	// time.
	sessions := cache.New(time.Hour, time.Hour)
	mw := negotiateAuthn(nil, kp, sessions, KerberosOnly, DefaultAuthErrorHandlers(), ServerAuthOptions{})
	srv := httptest.NewUnstartedServer(mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
	if err := ConfigureServer(srv.Config, ChannelBindingOff); err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	defer srv.Close()

	tr := srv.Client().Transport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.Header.Set(authorization, negotiateSpc+base64.StdEncoding.EncodeToString([]byte("first")))
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	// Read the body before closing it: closing it unread makes the
	// Transport discard the connection instead of keeping it idle, and the
	// close below would test nothing.
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || sessions.ItemCount() != 1 {
		t.Fatalf("status %d with %d handshakes kept; want 401 with one kept", resp.StatusCode, sessions.ItemCount())
	}
	ctx := <-kp.ctxs
	select {
	case <-ctx.released:
		t.Fatal("the context was released while its connection was still open")
	case <-time.After(100 * time.Millisecond):
	}

	tr.CloseIdleConnections()
	select {
	case <-ctx.released:
	case <-time.After(5 * time.Second):
		t.Fatal("the context was not released after its connection closed")
	}
	if n := sessions.ItemCount(); n != 0 {
		t.Errorf("%d handshakes still kept after the connection closed", n)
	}
}

// ConfigureServer keeps a ConnState callback already set.
func TestConfigureServer_KeepsConnState(t *testing.T) {
	var states []http.ConnState
	srv := &http.Server{ConnState: func(_ net.Conn, s http.ConnState) { states = append(states, s) }}
	if err := ConfigureServer(srv, ChannelBindingOff); err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	srv.ConnContext(context.Background(), c1)
	srv.ConnState(c1, http.StateNew)
	srv.ConnState(c1, http.StateClosed)
	if len(states) != 2 || states[0] != http.StateNew || states[1] != http.StateClosed {
		t.Errorf("existing ConnState saw %v, want [new closed]", states)
	}
}

func TestConnCloser(t *testing.T) {
	var c connCloser
	var ran []string
	c.onClose("a", 1, func() { ran = append(ran, "a1") })
	c.onClose("a", 2, func() { ran = append(ran, "a2") }) // replaces a1
	c.onClose("b", 1, func() { ran = append(ran, "b") })
	c.onClose("x", 1, func() { ran = append(ran, "x") })
	c.cancel("a", 1) // not a2's owner: no effect
	c.cancel("x", 1)
	c.close()
	if len(ran) != 2 || !(ran[0] == "a2" || ran[1] == "a2") {
		t.Fatalf("close ran %v, want a2 and b once each", ran)
	}
	c.close()
	if len(ran) != 2 {
		t.Fatalf("a second close ran cleanups again: %v", ran)
	}
	c.onClose("c", 1, func() { ran = append(ran, "c") })
	if len(ran) != 3 || ran[2] != "c" {
		t.Errorf("a cleanup registered after close did not run at once: %v", ran)
	}
}

func TestServerAuthOptions_ValidateMaxPendingHandshakes(t *testing.T) {
	if err := (ServerAuthOptions{MaxPendingHandshakes: -1}).Validate(); err == nil {
		t.Error("a negative cap was accepted")
	}
	if got := (ServerAuthOptions{}).maxPendingHandshakes(); got != DefaultMaxPendingHandshakes {
		t.Errorf("zero cap means %d, want DefaultMaxPendingHandshakes", got)
	}
}

// serveOn sends a Negotiate token over tr and returns the status, reading the
// body so that the connection goes back to tr's idle pool.
func serveOn(t *testing.T, tr *http.Transport, url, token string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set(authorization, negotiateSpc+base64.StdEncoding.EncodeToString([]byte(token)))
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// Connection IDs are unique across servers, not just within one.
func TestConfigureServer_ConnIDsUniqueAcrossServers(t *testing.T) {
	a, b := &http.Server{}, &http.Server{}
	for _, srv := range []*http.Server{a, b} {
		if err := ConfigureServer(srv, ChannelBindingOff); err != nil {
			t.Fatal(err)
		}
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	idA, _ := a.ConnContext(context.Background(), c1).Value(ContextKeyConnID).(uint64)
	idB, _ := b.ConnContext(context.Background(), c2).Value(ContextKeyConnID).(uint64)
	if idA == 0 || idA == idB {
		t.Fatalf("first connections of two servers got IDs %d and %d, want distinct non-zero IDs", idA, idB)
	}
}

// One middleware serving two servers: a handshake on one server is neither
// continued by a client of the other nor dropped when the other's connection
// closes.
func TestKerberosAuthn_SharedAcrossServers(t *testing.T) {
	kp := newContinuingKerberosProvider()
	sessions := cache.New(time.Hour, time.Hour)
	h := negotiateAuthn(nil, kp, sessions, KerberosOnly, DefaultAuthErrorHandlers(), ServerAuthOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	start := func() *httptest.Server {
		srv := httptest.NewUnstartedServer(h)
		if err := ConfigureServer(srv.Config, ChannelBindingOff); err != nil {
			t.Fatal(err)
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	srvA, srvB := start(), start()
	trA := srvA.Client().Transport.(*http.Transport).Clone()
	trB := srvB.Client().Transport.(*http.Transport).Clone()
	defer trA.CloseIdleConnections()
	defer trB.CloseIdleConnections()

	if s := serveOn(t, trA, srvA.URL, "first"); s != http.StatusUnauthorized {
		t.Fatalf("A first leg: status %d", s)
	}
	if s := serveOn(t, trB, srvB.URL, "first"); s != http.StatusUnauthorized {
		t.Fatalf("B first leg: status %d", s)
	}
	if n := kp.starts.Load(); n != 2 || sessions.ItemCount() != 2 {
		t.Fatalf("%d contexts started, %d kept; want 2 of each: B's token reached A's handshake", n, sessions.ItemCount())
	}
	ctxA, ctxB := <-kp.ctxs, <-kp.ctxs

	trB.CloseIdleConnections()
	select {
	case <-ctxB.released:
	case <-time.After(5 * time.Second):
		t.Fatal("B's context was not released after its connection closed")
	}
	select {
	case <-ctxA.released:
		t.Fatal("closing B's connection released A's handshake")
	default:
	}
	if s := serveOn(t, trA, srvA.URL, "second"); s != http.StatusUnauthorized || kp.starts.Load() != 2 {
		t.Fatalf("A second leg: status %d, %d contexts started; want A's own context continued", s, kp.starts.Load())
	}
}

// trackedCount counts the connections in a server's tracked map.
func trackedCount(m *sync.Map) int {
	n := 0
	m.Range(func(any, any) bool { n++; return true })
	return n
}

// A connection is tracked only while it has a handshake kept, so a ConnState
// hook that replaces gwim's leaves nothing behind once handshakes end.
func TestConfigureServer_TracksOnlyConnectionsWithHandshakes(t *testing.T) {
	srv := &http.Server{}
	if err := ConfigureServer(srv, ChannelBindingOff); err != nil {
		t.Fatal(err)
	}
	srv.ConnState = func(net.Conn, http.ConnState) {} // replaces gwim's hook, unchained
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ctx := srv.ConnContext(context.Background(), c1)
	closer := ctx.Value(ContextKeyConnCloser).(*connCloser)
	if closer.tracked == nil {
		t.Fatal("a pointer connection is not tracked")
	}
	if n := trackedCount(closer.tracked); n != 0 {
		t.Fatalf("%d connections tracked before any handshake", n)
	}

	p := newPendingHandshakes(newFakePendingCache(time.Hour), ServerAuthOptions{MaxPendingHandshakes: 4})
	r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
	for _, end := range []string{"completes", "expires"} {
		s := &fakePending{}
		if err := p.keep(r, "K1", s); err != nil {
			t.Fatal(err)
		}
		if n := trackedCount(closer.tracked); n != 1 {
			t.Fatalf("%d connections tracked with a handshake kept, want 1", n)
		}
		if end == "completes" {
			p.sessions.Delete("K1")
		} else {
			p.sessions.Set("K1", s, time.Nanosecond) // as keep would, but expiring
			time.Sleep(time.Millisecond)
			p.sessions.DeleteExpired()
		}
		if n := trackedCount(closer.tracked); n != 0 || s.releases.Load() != 1 {
			t.Fatalf("after the handshake %s: %d connections tracked, released %d times; want 0 and once", end, n, s.releases.Load())
		}
	}
}

type valueConn struct{ net.Conn }
type unhashableConn struct {
	net.Conn
	b []byte
}

// A connection held by value, even one that cannot be hashed, neither panics
// nor is tracked.
func TestConfigureServer_ValueConnection(t *testing.T) {
	srv := &http.Server{}
	if err := ConfigureServer(srv, ChannelBindingOff); err != nil {
		t.Fatal(err)
	}
	conn := valueConn{Conn: unhashableConn{}}
	ctx := srv.ConnContext(context.Background(), conn)
	closer := ctx.Value(ContextKeyConnCloser).(*connCloser)
	if closer.tracked != nil {
		t.Error("a connection held by value is tracked")
	}
	p := newPendingHandshakes(newFakePendingCache(time.Hour), ServerAuthOptions{})
	if err := p.keep(httptest.NewRequest("GET", "/", nil).WithContext(ctx), "K1", &fakePending{}); err != nil {
		t.Fatal(err)
	}
	srv.ConnState(conn, http.StateClosed)
}

// A raw NTLM token on a connection that has a Negotiate handshake kept drops
// that handshake, as a failed leg does.
func TestKerberosAuthn_RawNTLMDropsKeptHandshake(t *testing.T) {
	kp := newContinuingKerberosProvider()
	sessions := cache.New(time.Hour, time.Hour)
	h := negotiateAuthn(nil, kp, sessions, KerberosOnly, DefaultAuthErrorHandlers(), ServerAuthOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), negotiateRequest("first", 1))
	if sessions.ItemCount() != 1 {
		t.Fatalf("%d handshakes kept, want 1", sessions.ItemCount())
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("NTLMSSP\x00\x01\x00\x00\x00", 1))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("raw NTLM token: status %d, want 401", rr.Code)
	}
	if sessions.ItemCount() != 0 {
		t.Errorf("%d handshakes still kept after the raw NTLM token", sessions.ItemCount())
	}
	select {
	case <-(<-kp.ctxs).released:
	default:
		t.Error("the kept handshake's context was not released")
	}
}

// A contract violation in one close cleanup is recovered and does not stop
// the others; any other panic is raised again, after every cleanup has run.
func TestConnCloser_CleanupPanics(t *testing.T) {
	violate := func() { contract.Require(false, "a cleanup's contract") }

	var c connCloser
	var ran bool
	c.onClose("bad", 1, violate)
	c.onClose("good", 1, func() { ran = true })
	c.close() // must not panic
	if !ran {
		t.Error("a cleanup after the violating one did not run")
	}
	c.onClose("late", 1, violate) // on a closed connection: runs at once, must not panic

	var d connCloser
	ran = false
	d.onClose("bad", 1, func() { panic("foreign") })
	d.onClose("good", 1, func() { ran = true })
	func() {
		defer func() {
			if p := recover(); p != "foreign" {
				t.Errorf("close raised %v, want the foreign panic", p)
			}
		}()
		d.close()
	}()
	if !ran {
		t.Error("a cleanup was skipped after a foreign panic")
	}
}

// violatingPending is a session whose release breaks a contract.
type violatingPending struct{ fakePending }

func (s *violatingPending) release() {
	s.fakePending.release()
	contract.Require(false, "release of a broken session")
}

// A violation while releasing a handshake as its connection closes neither
// panics nor keeps the slot.
func TestPendingHandshakes_ReleaseViolationOnClose(t *testing.T) {
	p := newPendingHandshakes(cache.New(time.Hour, 0), ServerAuthOptions{MaxPendingHandshakes: 1})
	closer := &connCloser{}
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), ContextKeyConnCloser, closer))
	if err := p.keep(r, "K1", &violatingPending{}); err != nil {
		t.Fatal(err)
	}
	closer.close()
	if n := p.count(); n != 0 {
		t.Fatalf("%d slots taken after the close, want 0", n)
	}
	if err := p.keep(r, "K2", &fakePending{}); err != nil {
		t.Errorf("the slot was not given back: %v", err)
	}
}
