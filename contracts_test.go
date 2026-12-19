// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package gwim

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// panicsWith reports whether f panics with a message containing want.
func panicsWith(t *testing.T, want string, f func()) {
	t.Helper()
	defer func() {
		t.Helper()
		p := recover()
		if p == nil {
			t.Errorf("did not panic, want %q", want)
			return
		}
		if msg, _ := p.(string); !strings.Contains(msg, want) {
			t.Errorf("panicked with %v, want %q", p, want)
		}
	}()
	f()
}

func TestNilOptionsAreErrors(t *testing.T) {
	if _, err := NewSSPIProvider(WithNTLM(), nil); err == nil {
		t.Error("NewSSPIProvider accepted a nil option")
	}
	if _, err := NewLDAPProvider(nil); err == nil {
		t.Error("NewLDAPProvider accepted a nil option")
	}
	if _, _, err := NewNegotiateTransport("HTTP/api.example.local", nil); err == nil {
		t.Error("NewNegotiateTransport accepted a nil option")
	}
}

func TestNewSSPIProvider_UnknownChannelBindingMode(t *testing.T) {
	if p, err := NewSSPIProvider(WithChannelBinding(ChannelBindingMode(42))); err == nil {
		p.Close()
		t.Error("an unknown channel binding mode was accepted")
	}
}

// Configuration that can never work is refused before the directory is
// contacted.
func TestNewLDAPProvider_RejectsNegativeTTL(t *testing.T) {
	_, err := NewLDAPProvider(
		WithLDAPAddress("dc01.invalid:636"),
		WithLDAPUsersDN("OU=Users,DC=corp,DC=local"),
		WithLDAPServiceAccountSPN("ldap/dc01.invalid"),
		WithLDAPConnectionTTL(-time.Minute),
	)
	if err == nil || !strings.Contains(err.Error(), "TTL") {
		t.Errorf("err = %v, want the TTL refused", err)
	}
}

func TestZeroValueProviders(t *testing.T) {
	next := http.NotFoundHandler()
	panicsWith(t, "NewSSPIProvider", func() { (&SSPIProvider{}).Middleware(next) })
	panicsWith(t, "NewLDAPProvider", func() { (&LDAPProvider{}).Middleware(next) })
	if err := (&SSPIProvider{}).Close(); err != nil {
		t.Errorf("SSPIProvider{}.Close() = %v", err)
	}
	if err := (&LDAPProvider{}).Close(); err != nil {
		t.Errorf("LDAPProvider{}.Close() = %v", err)
	}
	if _, err := (&LDAPProvider{}).Groups(context.Background(), "alice"); !errors.Is(err, ErrLDAPConnection) {
		t.Errorf("LDAPProvider{}.Groups err = %v, want ErrLDAPConnection", err)
	}
}

func TestServerConfigurationNeedsAServer(t *testing.T) {
	panicsWith(t, "ConfigureNTLM", func() { ConfigureNTLM(nil) })
	if err := ConfigureChannelBinding(nil); err == nil {
		t.Error("ConfigureChannelBinding(nil) succeeded")
	}
}

func TestContextHelpersNeedARequest(t *testing.T) {
	for name, f := range map[string]func(){
		"User":              func() { User(nil) },
		"SetUser":           func() { SetUser(nil, "alice") },
		"UserDomain":        func() { UserDomain(nil) },
		"SetUserDomain":     func() { SetUserDomain(nil, "corp") },
		"UserGroups":        func() { UserGroups(nil) },
		"SetUserGroups":     func() { SetUserGroups(nil, nil) },
		"UserAttributes":    func() { UserAttributes(nil) },
		"SetUserAttributes": func() { SetUserAttributes(nil, nil) },
	} {
		panicsWith(t, name, f)
	}
	// The helpers still work on a real request.
	if u, ok := User(SetUser(httptest.NewRequest("GET", "/", nil), `CORP\Alice`)); !ok || u != "alice" {
		t.Errorf("User = %q, %v", u, ok)
	}
}

// OnInternalError receives a violation callers can recognise through the
// re-exported type.
func TestContractViolationIsRecognisable(t *testing.T) {
	var got error
	h := AuthErrorHandlers{OnInternalError: func(w http.ResponseWriter, r *http.Request, err error) { got = err }}
	h.GetOnInternalError()(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), &ContractViolation{Kind: "invariant", Message: "x"})
	var v *ContractViolation
	if !errors.As(got, &v) || v.Message != "x" {
		t.Errorf("got %v, want a *ContractViolation", got)
	}
}
