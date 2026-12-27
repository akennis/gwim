// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

func ntlmRequest(connID uint64, token string) *http.Request {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set(authorization, "NTLM "+base64.StdEncoding.EncodeToString([]byte(token)))
	return onConn(req, connID)
}

// Whatever way a handshake ends, its SSPI context is released exactly once.
func TestNtlmAuthn_ContextReleasedExactlyOnce(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	tests := []struct {
		name       string
		ctx        *mockNtlmServerContext
		connID     uint64
		requests   int
		wantStatus int
	}{
		{"OneStepSuccess", &mockNtlmServerContext{username: `CORP\alice`, updateErrs: []error{sspi.SEC_E_OK}}, 7, 1, http.StatusOK},
		{"TwoStepSuccess", &mockNtlmServerContext{username: `CORP\alice`, updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED, sspi.SEC_E_OK}}, 7, 2, http.StatusOK},
		{"FirstLegFails", &mockNtlmServerContext{updateErrs: []error{sspi.SEC_E_LOGON_DENIED}}, 7, 1, http.StatusUnauthorized},
		{"SecondLegFails", &mockNtlmServerContext{updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED, sspi.SEC_E_LOGON_DENIED}}, 7, 2, http.StatusUnauthorized},
		{"UsernameLookupFails", &mockNtlmServerContext{updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED, sspi.SEC_E_OK}}, 7, 2, http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authCache := cache.New(time.Minute, time.Minute)
			np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{tt.ctx}}
			h := negotiateAuthn(nil, np, authCache, KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{})(ok)

			var rr *httptest.ResponseRecorder
			for i := 0; i < tt.requests; i++ {
				rr = httptest.NewRecorder()
				h.ServeHTTP(rr, ntlmRequest(tt.connID, fmt.Sprintf("leg%d", i)))
			}
			if rr.Code != tt.wantStatus {
				t.Errorf("final status = %d, want %d", rr.Code, tt.wantStatus)
			}
			if tt.ctx.releases != 1 {
				t.Errorf("context released %d times, want exactly 1", tt.ctx.releases)
			}
			if n := authCache.ItemCount(); n != 0 {
				t.Errorf("%d sessions left in the cache", n)
			}
			if np.index != 1 {
				t.Errorf("%d contexts created, want 1", np.index)
			}
		})
	}
}

// A handshake abandoned after its first leg is released by cache expiry, once.
func TestNtlmAuthn_AbandonedHandshakeReleasedOnExpiry(t *testing.T) {
	ctx := &lockedNtlmContext{results: []error{sspi.SEC_I_CONTINUE_NEEDED}}
	authCache := cache.New(5*time.Millisecond, 5*time.Millisecond)
	h := negotiateAuthn(nil, &fixedNtlmProvider{ctx: ctx}, authCache, KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	h.ServeHTTP(httptest.NewRecorder(), ntlmRequest(9, "leg0"))
	if n := ctx.releases.Load(); n != 0 {
		t.Fatalf("context released %d times while the handshake is still open", n)
	}
	deadline := time.Now().Add(2 * time.Second)
	for ctx.releases.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := ctx.releases.Load(); n != 1 {
		t.Errorf("context released %d times after expiry, want 1", n)
	}
}

// lockedNtlmContext is a context that detects concurrent use and use after
// release - the two things the session lock exists to prevent.
type lockedNtlmContext struct {
	results  []error
	mu       sync.Mutex
	next     int
	inUse    atomic.Int32
	released atomic.Bool
	releases atomic.Int32
	misuse   atomic.Int32
}

func (c *lockedNtlmContext) enter() {
	if c.inUse.Add(1) != 1 || c.released.Load() {
		c.misuse.Add(1)
	}
	time.Sleep(time.Millisecond) // widen any overlap
}

func (c *lockedNtlmContext) Update(_, _ []byte) (bool, []byte, error) {
	c.enter()
	defer c.inUse.Add(-1)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.next >= len(c.results) {
		return false, nil, sspi.SEC_E_LOGON_DENIED
	}
	c.next++
	switch r := c.results[c.next-1]; r {
	case sspi.SEC_E_OK:
		return true, nil, nil
	case sspi.SEC_I_CONTINUE_NEEDED:
		return false, []byte(fakeNtlmChallenge), nil
	default:
		return false, nil, r
	}
}

func (c *lockedNtlmContext) PackageName() (string, error) {
	c.enter()
	defer c.inUse.Add(-1)
	return ntlmPackage, nil
}

func (c *lockedNtlmContext) GetUsername() (string, error) {
	c.enter()
	defer c.inUse.Add(-1)
	return `CORP\alice`, nil
}

func (c *lockedNtlmContext) Release() error {
	c.enter()
	defer c.inUse.Add(-1)
	c.released.Store(true)
	c.releases.Add(1)
	return nil
}

type fixedNtlmProvider struct {
	ctx     serverContext
	created atomic.Int32
}

func (p *fixedNtlmProvider) NewServerContext(*sspi.Credentials, uint32) serverContext {
	p.created.Add(1)
	return p.ctx
}

// Many requests racing on one connection's session must never touch the SSPI
// context concurrently, never touch it after release, and release it once.
func TestNtlmAuthn_ConcurrentRequestsOnOneSession(t *testing.T) {
	for round := 0; round < 20; round++ {
		ctx := &lockedNtlmContext{results: []error{sspi.SEC_I_CONTINUE_NEEDED, sspi.SEC_E_OK}}
		authCache := cache.New(time.Minute, time.Minute)
		var served atomic.Int32
		h := negotiateAuthn(nil, &fixedNtlmProvider{ctx: ctx}, authCache, KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{})(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served.Add(1) }))

		// First leg leaves the session in the cache.
		h.ServeHTTP(httptest.NewRecorder(), ntlmRequest(5, "leg0"))

		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				h.ServeHTTP(httptest.NewRecorder(), ntlmRequest(5, "leg1"))
			}()
		}
		wg.Wait()

		if n := ctx.misuse.Load(); n != 0 {
			t.Fatalf("round %d: context used concurrently or after release %d times", round, n)
		}
		if n := ctx.releases.Load(); n != 1 {
			t.Fatalf("round %d: context released %d times, want 1", round, n)
		}
		if n := served.Load(); n != 1 {
			t.Fatalf("round %d: %d requests authenticated, want exactly 1", round, n)
		}
	}
}

// A token over HTTP/2 is refused without reaching SSPI, but the bare challenge
// still goes out so that browsers fall back to HTTP/1.1.
func TestNtlmAuthn_HTTP2(t *testing.T) {
	asHTTP2 := func(r *http.Request) *http.Request {
		r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
		return r
	}
	newHandler := func(np contextProvider, next http.Handler) http.Handler {
		return negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{})(next)
	}
	unreachable := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("next handler reached") })

	t.Run("TokenRefused", func(t *testing.T) {
		np := &fixedNtlmProvider{ctx: &lockedNtlmContext{results: []error{sspi.SEC_E_OK}}}
		rr := httptest.NewRecorder()
		newHandler(np, unreachable).ServeHTTP(rr, asHTTP2(ntlmRequest(3, "token")))
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rr.Code)
		}
		if got := rr.Header().Get(wwwAuthenticate); got != ntlmScheme {
			t.Errorf("%s = %q, want %q", wwwAuthenticate, got, ntlmScheme)
		}
		if n := np.created.Load(); n != 0 {
			t.Errorf("%d SSPI contexts created, want 0", n)
		}
	})
	t.Run("ChallengeStillSent", func(t *testing.T) {
		rr := httptest.NewRecorder()
		newHandler(&fixedNtlmProvider{}, unreachable).ServeHTTP(rr, asHTTP2(onConn(httptest.NewRequest("GET", "/", nil), 3)))
		if got := rr.Header().Values(wwwAuthenticate); rr.Code != http.StatusUnauthorized || !slices.Equal(got, []string{negotiate, ntlmScheme}) {
			t.Errorf("status = %d, %s = %q; want 401 and the Negotiate and NTLM challenges", rr.Code, wwwAuthenticate, got)
		}
	})
	t.Run("ResumedSessionUnaffected", func(t *testing.T) {
		reached := false
		req := asHTTP2(onConn(httptest.NewRequest("GET", "/", nil), 3))
		req = req.WithContext(withIdentity(req.Context(), "alice", "corp"))
		rr := httptest.NewRecorder()
		newHandler(&fixedNtlmProvider{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })).ServeHTTP(rr, req)
		if !reached || rr.Code != http.StatusOK {
			t.Errorf("reached = %v, status = %d; an already-authenticated HTTP/2 request must pass", reached, rr.Code)
		}
	})
}

// A handshake that succeeds but yields no name is an identity error, as it is
// for Kerberos, not an authentication failure.
func TestNtlmAuthn_NameFailureIsIdentityError(t *testing.T) {
	np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{{updateErrs: []error{sspi.SEC_E_OK}}}}
	var identityErr, authFailed bool
	h := AuthErrorHandlers{
		OnIdentityError: func(w http.ResponseWriter, r *http.Request, err error) {
			identityErr = true
			w.WriteHeader(http.StatusInternalServerError)
		},
		OnAuthFailed: func(w http.ResponseWriter, r *http.Request, err error) {
			authFailed = true
			w.WriteHeader(http.StatusUnauthorized)
		},
	}
	mw := negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, h, ServerAuthOptions{})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler reached without an identity")
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(authorization, ntlmSpc+base64.StdEncoding.EncodeToString([]byte("token")))
	req = onConn(req, 7)
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if !identityErr || authFailed {
		t.Errorf("identity error handler called = %v, auth failed handler called = %v; want true, false", identityErr, authFailed)
	}
}
