// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

func TestSplitPrincipal(t *testing.T) {
	tests := []struct {
		input, domain, user string
	}{
		{"alice@CORP.EXAMPLE.COM", "corp.example.com", "alice"},
		{`CORP\Alice`, "corp", "alice"},
		{"alice", "", "alice"},
		{"", "", ""},
		{"@realm", "realm", ""},
		{`domain\`, "domain", ""},
		{`A\B\carol`, `a\b`, "carol"},
		{"dave@one@two", "one@two", "dave"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			domain, user := SplitPrincipal(tt.input)
			if domain != tt.domain || user != tt.user {
				t.Errorf("SplitPrincipal(%q) = (%q, %q), want (%q, %q)", tt.input, domain, user, tt.domain, tt.user)
			}
			if got := NormalizeUsername(tt.input); got != tt.user {
				t.Errorf("NormalizeUsername(%q) = %q, want %q", tt.input, got, tt.user)
			}
		})
	}
}

// domainCase describes one principal presented to a middleware under a given
// allow-list, and what the middleware must do with it.
type domainCase struct {
	name       string
	principal  string
	allowed    []string
	wantStatus int
	wantUser   string
	wantDomain string
}

func domainCases(own, other, bare string, ownDomain string) []domainCase {
	return []domainCase{
		{"NoList_AcceptsOwn", own, nil, http.StatusOK, "alice", ownDomain},
		{"NoList_AcceptsOther", other, nil, http.StatusOK, "alice", "other"},
		// A principal without a domain is refused whatever the list says: the
		// LDAP middleware could not tell it from a same-named account elsewhere.
		{"NoList_RejectsBare", bare, nil, http.StatusInternalServerError, "", ""},
		{"List_AcceptsOwn", own, []string{"elsewhere", " " + ownDomain + " "}, http.StatusOK, "alice", ownDomain},
		{"List_IsCaseInsensitive", own, []string{"CoRp"}, http.StatusOK, "alice", "corp"},
		{"List_RejectsOther", other, []string{"corp"}, http.StatusForbidden, "", ""},
		{"List_RejectsBare", bare, []string{"corp"}, http.StatusInternalServerError, "", ""},
	}
}

// runDomainCase drives mw with one request and checks the outcome.
func runDomainCase(t *testing.T, tt domainCase, mw func(http.Handler) http.Handler, authHeader string) {
	t.Helper()
	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		user, _ := r.Context().Value(ContextKeyUsername).(string)
		domain, _ := r.Context().Value(ContextKeyUserDomain).(string)
		if user != tt.wantUser || domain != tt.wantDomain {
			t.Errorf("context carries (%q, %q), want (%q, %q)", domain, user, tt.wantDomain, tt.wantUser)
		}
	})

	req := onConn(httptest.NewRequest("GET", "http://example.com/", nil), 1)
	req.Header.Set(authorization, authHeader)
	rr := httptest.NewRecorder()
	mw(next).ServeHTTP(rr, req)

	if rr.Code != tt.wantStatus {
		t.Errorf("status = %d, want %d", rr.Code, tt.wantStatus)
	}
	if wantReached := tt.wantStatus == http.StatusOK; reached != wantReached {
		t.Errorf("next handler reached = %v, want %v", reached, wantReached)
	}
}

func TestKerberosAuthn_AllowedDomains(t *testing.T) {
	header := "Negotiate " + base64.StdEncoding.EncodeToString([]byte("token"))
	for _, tt := range domainCases("Alice@CORP", "alice@OTHER", "alice", "corp") {
		t.Run(tt.name, func(t *testing.T) {
			kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: tt.principal}, authDone: true}
			mw := testKerberosAuthn(kp, DefaultAuthErrorHandlers(), ServerAuthOptions{AllowedDomains: tt.allowed})
			runDomainCase(t, tt, mw, header)
		})
	}
}

func TestNtlmAuthn_AllowedDomains(t *testing.T) {
	header := "NTLM " + base64.StdEncoding.EncodeToString([]byte("token"))
	for _, tt := range domainCases(`CORP\Alice`, `OTHER\alice`, "alice", "corp") {
		t.Run(tt.name, func(t *testing.T) {
			np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{{username: tt.principal, updateErrs: []error{sspi.SEC_E_OK}}}}
			mw := negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{AllowedDomains: tt.allowed})
			runDomainCase(t, tt, mw, header)
		})
	}
}

func TestAllowedDomains_CustomHandlers(t *testing.T) {
	header := "Negotiate " + base64.StdEncoding.EncodeToString([]byte("token"))
	newMW := func(h AuthErrorHandlers) func(http.Handler) http.Handler {
		h.ApplyGeneralError()
		kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: "alice@OTHER"}, authDone: true}
		return testKerberosAuthn(kp, h, ServerAuthOptions{AllowedDomains: []string{"corp"}})
	}
	teapot := func(w http.ResponseWriter, r *http.Request, err error) { w.WriteHeader(http.StatusTeapot) }
	gone := func(w http.ResponseWriter, r *http.Request, err error) { w.WriteHeader(http.StatusGone) }

	t.Run("Specific", func(t *testing.T) {
		tt := domainCase{wantStatus: http.StatusTeapot}
		runDomainCase(t, tt, newMW(AuthErrorHandlers{OnDomainNotAllowed: teapot, OnGeneralError: gone}), header)
	})
	t.Run("GeneralCatchAll", func(t *testing.T) {
		tt := domainCase{wantStatus: http.StatusGone}
		runDomainCase(t, tt, newMW(AuthErrorHandlers{OnGeneralError: gone}), header)
	})
}

// A blank entry in the allow-list must not admit a principal with no domain.
func TestDomainAllowed_BlankEntries(t *testing.T) {
	for _, allowed := range [][]string{{""}, {" "}, {"CORP", ""}} {
		o := ServerAuthOptions{AllowedDomains: allowed}
		if o.domainAllowed("") {
			t.Errorf("AllowedDomains %q admitted a principal with no domain", allowed)
		}
	}
	if !(ServerAuthOptions{AllowedDomains: []string{"CORP", ""}}).domainAllowed("corp") {
		t.Error("a blank entry stopped a listed domain from matching")
	}
	if !(ServerAuthOptions{}).domainAllowed("") {
		t.Error("with no allow-list every principal is accepted")
	}
}
