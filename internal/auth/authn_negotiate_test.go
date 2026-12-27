// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickmn/go-cache"
)

// The zero value of AcceptedPackages is the Kerberos-only policy, so a
// caller that sets nothing requires Kerberos.
func TestAcceptedPackages_ZeroValueIsKerberosOnly(t *testing.T) {
	var zero AcceptedPackages
	if zero != KerberosOnly || zero.allowsNTLM() {
		t.Fatalf("zero AcceptedPackages = %d, allowsNTLM %v; want KerberosOnly", zero, zero.allowsNTLM())
	}
	for _, tt := range []struct {
		accepted AcceptedPackages
		pkg      string
		want     bool
	}{
		{KerberosOnly, "Kerberos", true},
		{KerberosOnly, "kerberos", true},
		{KerberosOnly, "NTLM", false},
		{KerberosOnly, "Negotiate", false},
		{KerberosOnly, "pku2u", false},
		{KerberosOnly, "", false},
		{KerberosOrNTLM, "Kerberos", true},
		{KerberosOrNTLM, "NTLM", true},
		{KerberosOrNTLM, "ntlm", true},
		{KerberosOrNTLM, "Negotiate", false},
		{KerberosOrNTLM, "pku2u", false},
		{KerberosOrNTLM, "", false},
	} {
		if got := tt.accepted.accepts(tt.pkg); got != tt.want {
			t.Errorf("%v accepts %q = %v, want %v", tt.accepted, tt.pkg, got, tt.want)
		}
	}
}

// policyRequest sends one request carrying header through a middleware
// built on sc with accepted, and reports the response and the refusal.
func policyRequest(t *testing.T, accepted AcceptedPackages, sc *scriptedKerberosContext, header string) (rr *httptest.ResponseRecorder, reached bool, refusal error) {
	t.Helper()
	h := DefaultAuthErrorHandlers()
	inner := h.OnAuthFailed
	h.OnAuthFailed = func(w http.ResponseWriter, r *http.Request, err error) {
		refusal = err
		inner(w, r, err)
	}
	kp := &scriptedKerberosProvider{ctx: sc}
	mw := negotiateAuthn(nil, kp, cache.New(time.Minute, time.Minute), accepted, h, ServerAuthOptions{})
	req := onConn(httptest.NewRequest("GET", "/", nil), 7)
	if header != "" {
		req.Header.Set(authorization, header)
	}
	rr = httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })).ServeHTTP(rr, req)
	return rr, reached, refusal
}

// Kerberos only offers and accepts nothing but Negotiate: a bare request
// gets the Negotiate challenge alone, and a token under the NTLM scheme is
// treated as no token at all - it never reaches SSPI.
func TestNegotiateAuthn_KerberosOnlySpeaksOnlyNegotiate(t *testing.T) {
	for _, header := range []string{"", ntlmSpc + base64.StdEncoding.EncodeToString([]byte("token"))} {
		sc := &scriptedKerberosContext{steps: []scriptedKerberosStep{{done: true}}, username: "alice@CORP", pkg: kerberosPackage}
		rr, reached, _ := policyRequest(t, KerberosOnly, sc, header)
		if reached || rr.Code != http.StatusUnauthorized {
			t.Errorf("header %q: reached %v, status %d; want 401", header, reached, rr.Code)
		}
		if got := rr.Header().Values(wwwAuthenticate); !slices.Equal(got, []string{negotiate}) {
			t.Errorf("header %q: %s %q, want only %q", header, wwwAuthenticate, got, negotiate)
		}
		if len(sc.tokens) != 0 {
			t.Errorf("header %q: SSPI saw %d tokens, want 0", header, len(sc.tokens))
		}
	}
}

// Which completed handshakes each policy lets through. Kerberos only must
// refuse NTLM however it arrives; allowing NTLM must still refuse every
// package that is neither.
func TestNegotiateAuthn_PackagePolicy(t *testing.T) {
	negotiateToken := negotiateSpc + base64.StdEncoding.EncodeToString([]byte("spnego"))
	for _, tt := range []struct {
		name     string
		accepted AcceptedPackages
		pkg      string
		user     string
		want     bool
	}{
		{"KerberosOnly_Kerberos", KerberosOnly, "Kerberos", "alice@CORP.EXAMPLE.COM", true},
		{"KerberosOnly_SPNEGONTLM", KerberosOnly, "NTLM", `CORP\alice`, false},
		{"KerberosOnly_Other", KerberosOnly, "pku2u", "alice@CORP", false},
		{"KerberosOrNTLM_Kerberos", KerberosOrNTLM, "Kerberos", "alice@CORP.EXAMPLE.COM", true},
		{"KerberosOrNTLM_SPNEGONTLM", KerberosOrNTLM, "NTLM", `CORP\alice`, true},
		{"KerberosOrNTLM_Other", KerberosOrNTLM, "pku2u", "alice@CORP", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sc := &scriptedKerberosContext{steps: []scriptedKerberosStep{{done: true}}, username: tt.user, pkg: tt.pkg}
			rr, reached, refusal := policyRequest(t, tt.accepted, sc, negotiateToken)
			if reached != tt.want {
				t.Fatalf("reached %v, status %d, refusal %v; want reached %v", reached, rr.Code, refusal, tt.want)
			}
			if !tt.want && (refusal == nil || !strings.Contains(refusal.Error(), "authenticated with "+tt.pkg+", not "+tt.accepted.String())) {
				t.Errorf("refusal %v; want the package check to name %s", refusal, tt.pkg)
			}
			if sc.releases != 1 {
				t.Errorf("context released %d times, want 1", sc.releases)
			}
		})
	}
}

// A raw NTLM token under Negotiate - what Windows Server 2022 Edge sends -
// is refused before SSPI under Kerberos only, and handed to SSPI when NTLM
// is allowed.
func TestNegotiateAuthn_RawNTLMUnderNegotiate(t *testing.T) {
	header := negotiateSpc + base64.StdEncoding.EncodeToString(append(slices.Clone(ntlmSignature), 1))
	for _, accepted := range []AcceptedPackages{KerberosOnly, KerberosOrNTLM} {
		sc := &scriptedKerberosContext{steps: []scriptedKerberosStep{{out: "challenge"}}, pkg: ntlmPackage}
		rr, _, refusal := policyRequest(t, accepted, sc, header)
		if accepted == KerberosOnly {
			if len(sc.tokens) != 0 || refusal == nil || !strings.Contains(refusal.Error(), "raw NTLM token") {
				t.Errorf("%v: SSPI saw %d tokens, refusal %v; want the raw-NTLM refusal before SSPI", accepted, len(sc.tokens), refusal)
			}
			continue
		}
		want := negotiateSpc + base64.StdEncoding.EncodeToString([]byte("challenge"))
		if rr.Code != http.StatusUnauthorized || rr.Header().Get(wwwAuthenticate) != want || refusal != nil {
			t.Errorf("%v: status %d, %s %q, refusal %v; want the continuation %q", accepted, rr.Code, wwwAuthenticate, rr.Header().Get(wwwAuthenticate), refusal, want)
		}
	}
}

// The continuation goes back under the scheme the client used, and a
// handshake must finish under the scheme it began with: a leg under the
// other scheme drops it.
func TestNegotiateAuthn_SchemeKeptAcrossLegs(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, tt := range []struct {
		name          string
		first, second string
		want          bool
	}{
		{"NTLMThenNTLM", ntlmSpc, ntlmSpc, true},
		{"NegotiateThenNegotiate", negotiateSpc, negotiateSpc, true},
		{"NTLMThenNegotiate", ntlmSpc, negotiateSpc, false},
		{"NegotiateThenNTLM", negotiateSpc, ntlmSpc, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sc := &scriptedKerberosContext{
				steps:    []scriptedKerberosStep{{out: "challenge"}, {done: true}},
				username: `CORP\alice`,
				pkg:      ntlmPackage,
			}
			sessions := cache.New(time.Minute, time.Minute)
			var refusal error
			h := DefaultAuthErrorHandlers()
			h.OnAuthFailed = func(w http.ResponseWriter, r *http.Request, err error) {
				refusal = err
				w.WriteHeader(http.StatusUnauthorized)
			}
			reached := false
			mw := negotiateAuthn(nil, &scriptedKerberosProvider{ctx: sc}, sessions, KerberosOrNTLM, h, ServerAuthOptions{})(
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
			send := func(header string) *httptest.ResponseRecorder {
				req := onConn(httptest.NewRequest("GET", "/", nil), 7)
				req.Header.Set(authorization, header)
				rr := httptest.NewRecorder()
				mw.ServeHTTP(rr, req)
				return rr
			}

			rr := send(tt.first + enc("leg1"))
			if want := tt.first + enc("challenge"); rr.Header().Get(wwwAuthenticate) != want {
				t.Fatalf("leg 1: %s %q, want %q", wwwAuthenticate, rr.Header().Get(wwwAuthenticate), want)
			}
			send(tt.second + enc("leg2"))
			if reached != tt.want {
				t.Fatalf("leg 2: reached %v, refusal %v; want reached %v", reached, refusal, tt.want)
			}
			if !tt.want && len(sc.tokens) != 1 {
				t.Errorf("SSPI saw %d tokens, want only the first leg's", len(sc.tokens))
			}
			if sc.releases != 1 || sessions.ItemCount() != 0 {
				t.Errorf("context released %d times, %d sessions kept; want 1 and 0", sc.releases, sessions.ItemCount())
			}
		})
	}
}

// An unknown policy is a programming error, caught when the middleware is
// built rather than on some later request.
func TestNegotiateAuthn_UnknownPolicyPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("no panic for an unknown AcceptedPackages")
		}
	}()
	negotiateAuthn(nil, &scriptedKerberosProvider{}, cache.New(time.Minute, time.Minute), AcceptedPackages(7), DefaultAuthErrorHandlers(), ServerAuthOptions{})
}
