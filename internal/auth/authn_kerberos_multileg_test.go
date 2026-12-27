// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	spnego "github.com/alexbrainman/sspi/negotiate"
	"github.com/patrickmn/go-cache"
)

// scriptedKerberosContext answers each token with the next scripted step.
type scriptedKerberosContext struct {
	steps    []scriptedKerberosStep
	tokens   []string
	username string
	pkg      string
	releases int
}

type scriptedKerberosStep struct {
	done bool
	out  string
	err  error
}

func (c *scriptedKerberosContext) Update(token, _ []byte) (bool, []byte, error) {
	c.tokens = append(c.tokens, string(token))
	if len(c.tokens) > len(c.steps) {
		return false, nil, errors.New("unexpected token")
	}
	s := c.steps[len(c.tokens)-1]
	return s.done, []byte(s.out), s.err
}
func (c *scriptedKerberosContext) GetUsername() (string, error) { return c.username, nil }
func (c *scriptedKerberosContext) PackageName() (string, error) { return c.pkg, nil }
func (c *scriptedKerberosContext) Release() error               { c.releases++; return nil }

type scriptedKerberosProvider struct {
	ctx    *scriptedKerberosContext
	starts int
}

func (p *scriptedKerberosProvider) NewServerContext(*sspi.Credentials, uint32) serverContext {
	p.starts++
	return p.ctx
}

// negotiateRequest builds a request carrying token on connection connID, as
// ConfigureServer's ConnContext would mark it.
func negotiateRequest(token string, connID uint64) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set(authorization, negotiateSpc+base64.StdEncoding.EncodeToString([]byte(token)))
	return onConn(r, connID)
}

// An incomplete handshake gets SSPI's continuation token back in the 401 and
// keeps its context for the next token on the same connection; the final
// leg's token goes out with the response for the client's mutual
// authentication.
func TestKerberosAuthn_MultiLeg(t *testing.T) {
	sc := &scriptedKerberosContext{
		steps:    []scriptedKerberosStep{{out: "challenge"}, {done: true, out: "mutual"}},
		username: "alice@CORP.EXAMPLE.COM",
		pkg:      "Kerberos",
	}
	kp := &scriptedKerberosProvider{ctx: sc}
	mw := testKerberosAuthn(kp, DefaultAuthErrorHandlers(), ServerAuthOptions{})
	var user, domain string
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ = r.Context().Value(ContextKeyUsername).(string)
		domain, _ = r.Context().Value(ContextKeyUserDomain).(string)
	}))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("first", 7))
	if want := negotiateSpc + base64.StdEncoding.EncodeToString([]byte("challenge")); rr.Code != http.StatusUnauthorized || rr.Header().Get(wwwAuthenticate) != want {
		t.Fatalf("leg 1: status %d, %s %q; want 401 with the continuation %q", rr.Code, wwwAuthenticate, rr.Header().Get(wwwAuthenticate), want)
	}
	if sc.releases != 0 {
		t.Fatal("leg 1: the context was released before the handshake finished")
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, negotiateRequest("second", 7))
	if rr.Code != http.StatusOK || user != "alice" || domain != "corp.example.com" {
		t.Fatalf("leg 2: status %d, identity (%q, %q); want 200 for corp.example.com\\alice", rr.Code, domain, user)
	}
	if want := negotiateSpc + base64.StdEncoding.EncodeToString([]byte("mutual")); rr.Header().Get(wwwAuthenticate) != want {
		t.Errorf("leg 2: %s %q, want the mutual-authentication token %q", wwwAuthenticate, rr.Header().Get(wwwAuthenticate), want)
	}
	if kp.starts != 1 || strings.Join(sc.tokens, ",") != "first,second" {
		t.Errorf("contexts started %d, tokens %q; want both tokens fed to one context", kp.starts, sc.tokens)
	}
	if sc.releases != 1 {
		t.Errorf("context released %d times, want 1", sc.releases)
	}
}

// A continuation is only kept where it can be found again: on an HTTP/1.x
// connection with an ID. Otherwise the handshake is refused and its context
// released.
func TestKerberosAuthn_MultiLegNeedsTrackedConnection(t *testing.T) {
	for _, tt := range []struct {
		name   string
		connID uint64
		http2  bool
	}{{"HTTP2", 7, true}} {
		t.Run(tt.name, func(t *testing.T) {
			sc := &scriptedKerberosContext{steps: []scriptedKerberosStep{{out: "challenge"}}}
			mw := testKerberosAuthn(&scriptedKerberosProvider{ctx: sc}, DefaultAuthErrorHandlers(), ServerAuthOptions{})
			req := negotiateRequest("first", tt.connID)
			if tt.http2 {
				req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
			}
			rr := httptest.NewRecorder()
			mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("next handler reached") })).ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized || strings.Contains(rr.Header().Get(wwwAuthenticate), " ") {
				t.Errorf("status %d, %s %q; want 401 with no continuation", rr.Code, wwwAuthenticate, rr.Header().Get(wwwAuthenticate))
			}
			if sc.releases != 1 {
				t.Errorf("context released %d times, want 1", sc.releases)
			}
		})
	}
}

// The Kerberos middleware does not let Negotiate settle on NTLM.
func TestKerberosAuthn_RejectsOtherPackage(t *testing.T) {
	sc := &scriptedKerberosContext{steps: []scriptedKerberosStep{{done: true}}, username: `CORP\alice`, pkg: "NTLM"}
	mw := testKerberosAuthn(&scriptedKerberosProvider{ctx: sc}, DefaultAuthErrorHandlers(), ServerAuthOptions{})
	rr := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("next handler reached") })).ServeHTTP(rr, negotiateRequest("t", 7))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("status %d, want 401", rr.Code)
	}
}

// End to end against real SSPI: the real Kerberos middleware and the real
// client transport over TLS on a loopback. On a loopback Negotiate settles on
// NTLM, which takes more than one leg, so this drives the middleware's
// continuation path - the challenge going out, the context kept for the
// connection, the final token returned for mutual authentication - with real
// tokens. Accepting the package the loopback negotiates, the request must get
// through; holding out for Kerberos, the same handshake must be refused.
func TestKerberosAuthn_RealMultiLegLoopback(t *testing.T) {
	serverCreds, err := sspi.AcquireCredentials("", "Negotiate", sspi.SECPKG_CRED_INBOUND, nil)
	if err != nil {
		t.Skipf("cannot acquire server credentials: %v", err)
	}
	defer serverCreds.Release()
	clientCreds, err := spnego.AcquireCurrentUserCredentials()
	if err != nil {
		t.Skipf("cannot acquire client credentials: %v", err)
	}
	defer clientCreds.Release()
	cert := testCert(t, x509.ECDSAWithSHA256)

	// result is what one run saw: the response, how many requests carried
	// a token, whether the first token was a raw NTLM message rather than
	// SPNEGO, and the first error the middleware refused with.
	type result struct {
		status  int
		legs    int32
		user    string
		rawNTLM bool
		refusal error
	}
	run := func(t *testing.T, accepted AcceptedPackages, mode ChannelBindingMode) (result, error) {
		var n atomic.Int32
		var mu sync.Mutex
		var res result
		// Report why the middleware refused, so a failure says more than
		// its status.
		handlers := DefaultAuthErrorHandlers()
		for _, f := range []*AuthErrorHandler{&handlers.OnAuthFailed, &handlers.OnIdentityError} {
			inner := *f
			*f = func(w http.ResponseWriter, r *http.Request, err error) {
				t.Logf("middleware refused: %v", err)
				mu.Lock()
				if res.refusal == nil {
					res.refusal = err
				}
				mu.Unlock()
				inner(w, r, err)
			}
		}
		mw := negotiateAuthn(serverCreds, &defaultContextProvider{}, cache.New(time.Minute, 2*time.Minute), accepted, handlers, ServerAuthOptions{ChannelBinding: mode})
		inner := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, _ := r.Context().Value(ContextKeyUsername).(string)
			d, _ := r.Context().Value(ContextKeyUserDomain).(string)
			w.Header().Set("X-User", d+`\`+u)
		}))
		counting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if h := r.Header.Get(authorization); h != "" {
				if n.Add(1) == 1 && strings.HasPrefix(h, negotiateSpc) {
					tok, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(negotiateSpc):]))
					mu.Lock()
					res.rawNTLM = bytes.HasPrefix(tok, ntlmSignature)
					mu.Unlock()
				}
			}
			inner.ServeHTTP(w, r)
		})
		url, tr := bindingServer(t, cert, true, mode != ChannelBindingOff, counting)
		ct := &ClientTransport{base: tr, provider: &spnegoProvider{creds: clientCreds, spn: "HTTP/127.0.0.1"}, target: "HTTP/127.0.0.1", verifyMutual: true, bindConn: true}
		resp, err := (&http.Client{Transport: ct}).Get(url)
		mu.Lock()
		defer mu.Unlock()
		res.legs = n.Load()
		if err != nil {
			return res, err
		}
		resp.Body.Close()
		res.status, res.user = resp.StatusCode, resp.Header.Get("X-User")
		return res, nil
	}

	// Find out what the loopback negotiates by accepting anything once.
	pkg := probeLoopbackPackage(t, serverCreds, clientCreds)
	if !strings.EqualFold(pkg, ntlmPackage) {
		t.Skipf("Negotiate settles on %s on this loopback, not NTLM; the multi-leg path is not exercised", pkg)
	}

	// With binding off the NTLM-capable context asks SSPI for replay
	// detection rather than leaning on the binding; both must complete.
	for _, mode := range []ChannelBindingMode{ChannelBindingRequired, ChannelBindingOff} {
		name := "NTLMAllowed"
		if mode == ChannelBindingOff {
			name += "_BindingOff"
		}
		t.Run(name, func(t *testing.T) {
			res, err := run(t, KerberosOrNTLM, mode)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			if res.status != http.StatusOK || res.user == `\` || res.user == "" {
				t.Fatalf("status %d, user %q; want 200 with an identity", res.status, res.user)
			}
			if res.legs < 2 {
				t.Errorf("%d authenticated legs, want the multi-leg handshake", res.legs)
			}
		})
	}
	t.Run("KerberosRequired", func(t *testing.T) {
		res, err := run(t, KerberosOnly, ChannelBindingRequired)
		if err == nil && res.status != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401 for a %s handshake", res.status, pkg)
		}
		if res.refusal == nil {
			t.Fatal("refused without OnAuthFailed")
		}
		// Where it is refused depends on how the client wraps NTLM: a raw
		// NTLM first token is refused at once, before SSPI keeps a
		// context for it; NTLM inside SPNEGO goes through SSPI and is
		// refused by the package check once the handshake completes.
		if res.rawNTLM {
			if res.legs != 1 || !strings.Contains(res.refusal.Error(), "raw NTLM token") {
				t.Errorf("raw NTLM first token: %d legs, refused with %v; want the raw-NTLM refusal at leg 1", res.legs, res.refusal)
			}
		} else {
			if res.legs < 2 || !strings.Contains(res.refusal.Error(), "not "+kerberosPackage) {
				t.Errorf("SPNEGO first token: %d legs, refused with %v; want the package check after the multi-leg handshake", res.legs, res.refusal)
			}
		}
	})
}

// probeLoopbackPackage runs a Negotiate handshake in memory between the
// current user and this machine and reports the package it settles on.
func probeLoopbackPackage(t *testing.T, serverCreds, clientCreds *sspi.Credentials) string {
	t.Helper()
	cc, token, err := spnego.NewClientContext(clientCreds, "HTTP/127.0.0.1")
	if err != nil {
		t.Skipf("cannot start a client context: %v", err)
	}
	defer cc.Release()
	sc := (&defaultContextProvider{}).NewServerContext(serverCreds, sspi.ASC_REQ_CONNECTION)
	defer sc.Release()
	for i := 0; i < 6; i++ {
		done, out, err := sc.Update(token, nil)
		if err != nil {
			t.Skipf("loopback Negotiate is not available here: %v", err)
		}
		if done {
			pkg, err := sc.PackageName()
			if err != nil {
				t.Fatalf("PackageName: %v", err)
			}
			return pkg
		}
		if _, token, err = cc.Update(out); err != nil {
			t.Skipf("loopback Negotiate is not available here: %v", err)
		}
	}
	t.Skip("loopback Negotiate did not complete")
	return ""
}
