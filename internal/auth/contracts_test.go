// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akennis/gwim/internal/contract"
	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

// catchViolation runs f and returns the contract violation it raised, or nil.
func catchViolation(f func()) (v *contract.Violation) {
	defer func() { v = contract.AsViolation(recover()) }()
	f()
	return nil
}

// mustNotReach is a next handler that fails the test when a request gets
// through.
func mustNotReach(t *testing.T) http.Handler {
	return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Helper()
		t.Error("request reached the next handler")
	})
}

// --- guardStep ---------------------------------------------------------------

func TestGuardStep_ViolationRefusesRequest(t *testing.T) {
	var got error
	h := AuthErrorHandlers{OnInternalError: func(w http.ResponseWriter, r *http.Request, err error) {
		got = err
		w.WriteHeader(http.StatusTeapot)
	}}
	rr := httptest.NewRecorder()
	out := guardStep(rr, httptest.NewRequest("GET", "/", nil), h, func(w http.ResponseWriter, r *http.Request) *http.Request {
		contract.Invariant(false, "broken on purpose")
		return r
	})
	if out != nil {
		t.Fatal("a request whose step broke a contract was handed on")
	}
	if rr.Code != http.StatusTeapot {
		t.Errorf("status = %d, want the OnInternalError handler's", rr.Code)
	}
	var v *contract.Violation
	if !errors.As(got, &v) || v.Message != "broken on purpose" {
		t.Errorf("handler got %v, want the violation", got)
	}
}

func TestGuardStep_DefaultHandlerIs500(t *testing.T) {
	rr := httptest.NewRecorder()
	guardStep(rr, httptest.NewRequest("GET", "/", nil), AuthErrorHandlers{}, func(http.ResponseWriter, *http.Request) *http.Request {
		contract.Ensure(false, "x")
		return nil
	})
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rr.Code)
	}
}

// OnGeneralError must not stand in for OnInternalError: a violation's message
// names internal files and lines, which a catch-all might echo to the client.
func TestGuardStep_OnGeneralErrorDoesNotCoverInternalError(t *testing.T) {
	h := AuthErrorHandlers{OnGeneralError: func(w http.ResponseWriter, r *http.Request, err error) { w.WriteHeader(http.StatusTeapot) }}
	h.ApplyGeneralError()
	rr := httptest.NewRecorder()
	guardStep(rr, httptest.NewRequest("GET", "/", nil), h, func(http.ResponseWriter, *http.Request) *http.Request {
		contract.Require(false, "x")
		return nil
	})
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want the default 500", rr.Code)
	}
}

func TestGuardStep_ForeignPanicPropagates(t *testing.T) {
	sentinel := errors.New("not ours")
	defer func() {
		if p := recover(); p != sentinel {
			t.Fatalf("recovered %v, want the original panic", p)
		}
	}()
	guardStep(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), AuthErrorHandlers{}, func(http.ResponseWriter, *http.Request) *http.Request {
		panic(sentinel)
	})
}

// --- ensureAuthenticated -----------------------------------------------------

func TestEnsureAuthenticated(t *testing.T) {
	allow := ServerAuthOptions{AllowedDomains: []string{"CORP"}}
	tests := []struct {
		name, user, domain string
		opts               ServerAuthOptions
		ok                 bool
	}{
		{"whole", "alice", "corp", allow, true},
		{"any domain allowed", "alice", "partner", ServerAuthOptions{}, true},
		{"no user", "", "corp", allow, false},
		{"user not normalised", "Alice", "corp", allow, false},
		{"no domain", "alice", "", ServerAuthOptions{}, false},
		{"domain not lower-cased", "alice", "CORP", allow, false},
		{"domain not allowed", "alice", "partner", allow, false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		ctx := context.WithValue(r.Context(), ContextKeyUsername, tt.user)
		r = r.WithContext(context.WithValue(ctx, ContextKeyUserDomain, tt.domain))
		v := catchViolation(func() { ensureAuthenticated(r, tt.opts) })
		if (v == nil) != tt.ok {
			t.Errorf("%s: violation = %v, want ok=%v", tt.name, v, tt.ok)
		}
	}
}

// --- authentication middlewares ----------------------------------------------

func negotiateHeader(token string) string {
	return negotiateSpc + base64.StdEncoding.EncodeToString([]byte(token))
}

// identityErrorTeapot answers identity errors with 418, so a test can tell
// the explicit identity check from the 500 of the contract backstop.
var identityErrorTeapot = AuthErrorHandlers{OnIdentityError: func(w http.ResponseWriter, r *http.Request, err error) {
	w.WriteHeader(http.StatusTeapot)
}}

// A principal with a domain but no user name must never be authenticated:
// the request would go on with a domain and an empty username, which User
// reports as "nobody".
func TestKerberosAuthn_PrincipalWithoutUserRefused(t *testing.T) {
	for _, principal := range []string{`CORP\`, "@CORP.EXAMPLE.COM"} {
		kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: principal}, authDone: true}
		mw := negotiateAuthn(nil, kp, cache.New(time.Minute, time.Minute), KerberosOnly, identityErrorTeapot, ServerAuthOptions{})
		req := onConn(httptest.NewRequest("GET", "/", nil), 1)
		req.Header.Set(authorization, negotiateHeader("token"))
		rr := httptest.NewRecorder()
		mw(mustNotReach(t)).ServeHTTP(rr, req)
		if rr.Code != http.StatusTeapot {
			t.Errorf("%q: status = %d, want OnIdentityError's", principal, rr.Code)
		}
	}
}

func TestNtlmAuthn_PrincipalWithoutUserRefused(t *testing.T) {
	np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{{username: `CORP\`, updateErrs: []error{sspi.SEC_E_OK}}}}
	mw := negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, identityErrorTeapot, ServerAuthOptions{})
	req := onConn(httptest.NewRequest("GET", "/", nil), 1)
	req.Header.Set(authorization, ntlmSpc+base64.StdEncoding.EncodeToString([]byte("token")))
	rr := httptest.NewRecorder()
	mw(mustNotReach(t)).ServeHTTP(rr, req)
	if rr.Code != http.StatusTeapot {
		t.Errorf("status = %d, want OnIdentityError's", rr.Code)
	}
}

// An NTLM leg that SSPI says continues must carry a challenge; one that does
// not is refused, and its context released, rather than answered with a bare
// "NTLM " header the client can do nothing with.
func TestNtlmAuthn_ContinueWithoutChallengeRefused(t *testing.T) {
	sc := &mockNtlmServerContext{updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED}, noChallenge: true}
	np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{sc}}
	mw := negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, AuthErrorHandlers{}, ServerAuthOptions{})
	req := httptest.NewRequest("GET", "/", nil)
	req = onConn(req, 7)
	req.Header.Set(authorization, ntlmSpc+base64.StdEncoding.EncodeToString([]byte("token")))
	rr := httptest.NewRecorder()
	mw(mustNotReach(t)).ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rr.Code)
	}
	for _, v := range rr.Header().Values(wwwAuthenticate) {
		if strings.HasPrefix(v, ntlmSpc) {
			t.Errorf("sent challenge %q, want none", v)
		}
	}
	if sc.releases != 1 {
		t.Errorf("context released %d times, want 1", sc.releases)
	}
}

// A provider that hands back no context is a bug in this package; the
// request fails closed with an internal error instead of crashing.
func TestNtlmAuthn_MissingContextFailsClosed(t *testing.T) {
	mw := negotiateAuthn(nil, &mockNtlmProvider{}, cache.New(time.Minute, time.Minute), KerberosOrNTLM, AuthErrorHandlers{}, ServerAuthOptions{})
	req := onConn(httptest.NewRequest("GET", "/", nil), 7)
	req.Header.Set(authorization, ntlmSpc+base64.StdEncoding.EncodeToString([]byte("token")))
	rr := httptest.NewRecorder()
	mw(mustNotReach(t)).ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rr.Code)
	}
}

// --- channel binding ---------------------------------------------------------

func TestChannelBindingMode_Validate(t *testing.T) {
	for _, m := range []ChannelBindingMode{ChannelBindingOff, ChannelBindingWhenSupported, ChannelBindingRequired} {
		if err := m.Validate(); err != nil {
			t.Errorf("mode %d: %v", m, err)
		}
	}
	for _, m := range []ChannelBindingMode{-1, 3, 99} {
		if err := m.Validate(); err == nil {
			t.Errorf("mode %d accepted", m)
		}
		if err := (ServerAuthOptions{ChannelBinding: m}).Validate(); err == nil {
			t.Errorf("options with mode %d accepted", m)
		}
	}
}

func TestRequestChannelBindings_UnknownModeIsViolation(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	if v := catchViolation(func() { _, _ = requestChannelBindings(req, ChannelBindingMode(9)) }); v == nil {
		t.Error("an unknown mode was accepted")
	}
	if v := catchViolation(func() { ChannelBindingMode(9).acceptFlags() }); v == nil {
		t.Error("acceptFlags accepted an unknown mode")
	}
}

// With binding on and no certificate recorded, the answer is an error -
// never "no bindings, no error", which would authenticate unbound.
func TestRequestChannelBindings_FailsClosed(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	for _, m := range []ChannelBindingMode{ChannelBindingWhenSupported, ChannelBindingRequired} {
		cbt, err := requestChannelBindings(req, m)
		if err == nil || cbt != nil {
			t.Errorf("mode %d: got %d bytes, err %v; want an error", m, len(cbt), err)
		}
	}
}

func TestCreateChannelBindings_RejectsMissingCertificate(t *testing.T) {
	for _, c := range []*x509.Certificate{nil, {}} {
		if _, err := createChannelBindings(c); err == nil {
			t.Errorf("certificate %v accepted", c)
		}
	}
}

func TestSSPIToken(t *testing.T) {
	buf := []byte("abcdef")
	for _, n := range []uint32{0, 3, 6} {
		got, err := sspiToken(buf, n)
		if err != nil || len(got) != int(n) {
			t.Errorf("n=%d: %q, %v", n, got, err)
		}
	}
	if got, err := sspiToken(buf, 7); err == nil || got != nil {
		t.Errorf("n=7 beyond a 6-byte buffer: %q, %v; want an error", got, err)
	}
}

// --- LDAP --------------------------------------------------------------------

// brokenConnector violates the connector's contract: neither a connection
// nor an error.
func brokenConnector(LdapServerInfo) (ldapClient, error) { return nil, nil }

// Groups runs the lookup on a goroutine of its own, where nothing would
// recover a violation: it must come back as a lookup failure, not end the
// process.
func TestGroups_ViolationBecomesLookupError(t *testing.T) {
	withConnector(t, brokenConnector)
	g := NewGroupLookup(testServerInfo(), AuthErrorHandlers{})
	groups, err := g.Groups(context.Background(), "alice")
	if groups != nil || !errors.Is(err, ErrLDAPLookup) {
		t.Fatalf("Groups = %v, %v; want ErrLDAPLookup", groups, err)
	}
	var v *contract.Violation
	if !errors.As(err, &v) {
		t.Errorf("err %v does not carry the violation", err)
	}
}

func TestLDAPMiddleware_ViolationFailsClosed(t *testing.T) {
	withConnector(t, brokenConnector)
	info := testServerInfo()
	info.Domains = []string{"example.com"}
	g := NewGroupLookup(info, AuthErrorHandlers{})
	req := httptest.NewRequest("GET", "/", nil)
	ctx := context.WithValue(req.Context(), ContextKeyUsername, "alice")
	req = req.WithContext(context.WithValue(ctx, ContextKeyUserDomain, "example.com"))
	rr := httptest.NewRecorder()
	g.Middleware(mustNotReach(t)).ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rr.Code)
	}
}

func TestGroupLookupClose_LeavesPoolEmpty(t *testing.T) {
	g := NewGroupLookup(testServerInfo(), AuthErrorHandlers{})
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if len(g.pool) != 0 {
		t.Errorf("%d connections left in the pool", len(g.pool))
	}
}

// --- outbound transport ------------------------------------------------------

// A context that produces no first token would send the request with no
// Authorization header at all - unauthenticated rather than failed. It must
// be refused before anything is sent.
func TestClientTransport_EmptyInitialTokenRefused(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer server.Close()

	ctx := &mockSecurityContext{}
	ct := newMockTransport(server.Client().Transport, &mockSecurityProvider{context: ctx}, true)
	req, _ := http.NewRequest("GET", server.URL, nil)
	resp, err := ct.RoundTrip(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("RoundTrip succeeded without a token")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("server received %d requests, want none", n)
	}
	if !ctx.released {
		t.Error("the context was not released")
	}
}

func TestClientTransport_RequestWithoutURL(t *testing.T) {
	ct := newMockTransport(http.DefaultTransport, &mockSecurityProvider{}, true)
	for _, req := range []*http.Request{nil, {}} {
		if resp, err := ct.RoundTrip(req); err == nil || resp != nil {
			t.Errorf("RoundTrip(%v) = %v, %v; want an error", req, resp, err)
		}
	}
}

func TestClientTransport_CheckInvariant(t *testing.T) {
	p := &mockSecurityProvider{}
	whole := func() *ClientTransport {
		return &ClientTransport{base: http.DefaultTransport, provider: p, creds: &sspi.Credentials{}, allowedHosts: map[string]bool{"a": true}}
	}
	if v := catchViolation(whole().checkInvariant); v != nil {
		t.Errorf("a whole transport broke its invariant: %v", v)
	}
	withFallback := whole()
	withFallback.fallbackProvider, withFallback.fallbackCreds = p, &sspi.Credentials{}
	withFallback.capture, withFallback.plainBase, withFallback.serialize = &certCapture{}, http.DefaultTransport, true
	if v := catchViolation(withFallback.checkInvariant); v != nil {
		t.Errorf("a whole fallback transport broke its invariant: %v", v)
	}

	broken := map[string]func(*ClientTransport){
		"no allow-list":      func(c *ClientTransport) { c.allowedHosts = nil },
		"no provider":        func(c *ClientTransport) { c.provider = nil },
		"fallback, no lock":  func(c *ClientTransport) { c.fallbackProvider = p },
		"serialised, no one": func(c *ClientTransport) { c.serialize = true },
	}
	for name, breakIt := range broken {
		c := whole()
		breakIt(c)
		if v := catchViolation(c.checkInvariant); v == nil {
			t.Errorf("%s: invariant held", name)
		}
	}
}

func TestGSSAPIClient_ZeroValueRefused(t *testing.T) {
	var nilClient *GSSAPIClient
	for _, c := range []*GSSAPIClient{nilClient, {}} {
		if _, _, err := c.InitSecContext("ldap/dc01.corp.local", nil); err == nil {
			t.Error("a GSSAPI client without channel bindings started a bind")
		}
	}
}

// --- fuzzing -----------------------------------------------------------------

func FuzzSplitPrincipal(f *testing.F) {
	for _, s := range []string{"", "alice", `CORP\alice`, "alice@CORP.EXAMPLE.COM", `CORP\`, "@corp", `a\b\c`, "a@b@c", `dom\a@realm`, "İ@X"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		domain, user := SplitPrincipal(name)
		if user != strings.ToLower(user) || domain != strings.ToLower(domain) {
			t.Errorf("%q: parts %q, %q are not lower-cased", name, domain, user)
		}
		if strings.Contains(user, "@") {
			t.Errorf("%q: user %q still carries a realm", name, user)
		}
		if NormalizeUsername(name) != user {
			t.Errorf("%q: NormalizeUsername disagrees with SplitPrincipal", name)
		}
		if i := strings.Index(name, "@"); i >= 0 {
			if user != strings.ToLower(name[:i]) || domain != strings.ToLower(name[i+1:]) {
				t.Errorf("%q: split at the wrong @", name)
			}
		} else if !strings.Contains(name, `\`) && (domain != "" || user != strings.ToLower(name)) {
			t.Errorf("%q: a bare name gained a domain", name)
		}
	})
}

func FuzzClientAuthChallenge(f *testing.F) {
	for _, s := range []string{"", "Negotiate", "Negotiate dG9rZW4=", "Negotiate !!", "NTLM abc", "  Negotiate  dG9r ", "Negotiatex"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, header string) {
		resp := &http.Response{Header: http.Header{}}
		resp.Header.Add(wwwAuthenticate, header)
		token, err := clientAuthChallenge(resp, negotiate)
		if err != nil && token != nil {
			t.Errorf("%q: both a token and an error", header)
		}
		if token != nil && !strings.HasPrefix(strings.TrimSpace(header), negotiateSpc) {
			t.Errorf("%q: a token from a challenge of another scheme", header)
		}
	})
}

func FuzzDomainRootDN(f *testing.F) {
	for _, s := range []string{"", "OU=Users,DC=example,DC=com", "dc=a", "CN=x, DC=Corp ,dc=Local", ",,dc=,"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, dn string) {
		root := domainRootDN(dn)
		if root != strings.ToLower(root) {
			t.Errorf("%q: root %q is not lower-cased", dn, root)
		}
		if root == "" {
			return
		}
		parts := strings.Split(root, ",")
		labels := strings.Split(dnsNameOfRootDN(root), ".")
		if len(labels) < len(parts) {
			t.Fatalf("%q: DNS name %q has fewer labels than root %q has components", dn, dnsNameOfRootDN(root), root)
		}
		for i, part := range parts {
			if !strings.HasPrefix(part, "dc=") {
				t.Errorf("%q: root %q has a component %q that is not dc=", dn, root, part)
			}
			// A label is its component less the dc= prefix (a component may
			// itself contain dots, so compare only when it does not).
			if !strings.Contains(part, ".") && len(labels) == len(parts) && labels[i] != strings.TrimSpace(strings.TrimPrefix(part, "dc=")) {
				t.Errorf("%q: label %q does not match component %q", dn, labels[i], part)
			}
		}
	})
}

// Whatever the client sends and whatever principal SSPI reports, the
// Kerberos middleware hands a request on only with a whole, normalised,
// allowed identity, and otherwise answers it itself.
func FuzzKerberosAuthnIdentity(f *testing.F) {
	for _, s := range [][2]string{
		{negotiateHeader("t"), "alice@CORP.EXAMPLE.COM"},
		{negotiateHeader("t"), `CORP\alice`},
		{negotiateHeader("t"), `CORP\`},
		{negotiateHeader("t"), "alice"},
		{negotiateHeader("t"), "alice@PARTNER"},
		{"Negotiate ", "alice@CORP"},
		{"Basic abc", "alice@CORP"},
	} {
		f.Add(s[0], s[1])
	}
	opts := ServerAuthOptions{AllowedDomains: []string{"corp.example.com", "CORP"}}
	f.Fuzz(func(t *testing.T, header, principal string) {
		kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: principal}, authDone: true}
		mw := negotiateAuthn(nil, kp, cache.New(time.Minute, time.Minute), KerberosOnly, AuthErrorHandlers{}, opts)
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set(authorization, header)
		reached := false
		rr := httptest.NewRecorder()
		mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			ensureAuthenticated(r, opts)
		})).ServeHTTP(rr, req)
		if !reached && rr.Code < 400 {
			t.Errorf("request neither handed on nor refused: status %d", rr.Code)
		}
		if reached && rr.Code == http.StatusInternalServerError {
			t.Errorf("request handed on and also failed")
		}
	})
}
