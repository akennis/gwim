// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// namedCert returns a self-signed certificate with the given common name and
// DNS names, valid until notAfter.
func namedCert(t *testing.T, cn string, notAfter time.Time, dnsNames ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Example Org"}},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// storeReturning is a store whose search hands back leaf whatever is asked
// for, as the real substring search does for any name the subject contains.
func storeReturning(t *testing.T, leaf *x509.Certificate) *mockWinCertStore {
	t.Helper()
	return &mockWinCertStore{
		certByCommonNameFn: func(string) (*x509.Certificate, any, [][]*x509.Certificate, error) {
			return leaf, nil, nil, nil
		},
		certKeyFn: func(any) (crypto.Signer, error) { return newFakeSigner(t), nil },
	}
}

func TestCertMatchesSubject(t *testing.T) {
	leaf := namedCert(t, "App.Corp.Local", time.Now().Add(time.Hour), "app.corp.local", "alias.corp.local", "*.wild.corp.local")
	tests := []struct {
		subject string
		want    bool
	}{
		{"App.Corp.Local", true},
		{"app.corp.local", true},
		{"ALIAS.CORP.LOCAL", true},
		{"*.wild.corp.local", true},
		{"app", false},
		{"corp.local", false},
		{"app.corp.local.evil.example", false},
		{"x.wild.corp.local", false}, // names are compared, wildcards are not expanded
		{"Example Org", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := certMatchesSubject(leaf, tt.subject); got != tt.want {
			t.Errorf("certMatchesSubject(%q) = %v, want %v", tt.subject, got, tt.want)
		}
	}
}

func TestWin32CertStoreBackend_ExactMatch(t *testing.T) {
	leaf := namedCert(t, "notlocalhost.example", time.Now().Add(time.Hour), "notlocalhost.example", "alias.example")

	t.Run("Exact_RejectsSubstringMatch", func(t *testing.T) {
		store := storeReturning(t, leaf)
		verified := false
		b := &win32CertStoreBackend{exact: true, openFn: mockOpen(store), verifyFn: func(*x509.Certificate, x509.VerifyOptions) ([][]*x509.Certificate, error) {
			verified = true
			return [][]*x509.Certificate{{leaf}}, nil
		}}
		src, err := b.GetCertificate("localhost", StoreLocalMachine)
		if err == nil {
			src.Close()
			t.Fatal("expected an error for a certificate that only contains the requested name")
		}
		for _, want := range []string{`"localhost"`, "LocalMachine"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q should mention %q", err, want)
			}
		}
		if verified {
			t.Error("the mismatched certificate went on to chain validation")
		}
		if store.closeCalls != 1 {
			t.Errorf("store Close() called %d times, want 1", store.closeCalls)
		}
	})

	for _, subject := range []string{"notlocalhost.example", "NotLocalhost.Example", "alias.example"} {
		t.Run("Exact_Accepts_"+subject, func(t *testing.T) {
			store := storeReturning(t, leaf)
			b := &win32CertStoreBackend{exact: true, openFn: mockOpen(store), verifyFn: mockVerifyChain([]*x509.Certificate{leaf})}
			src, err := b.GetCertificate(subject, StoreLocalMachine)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if store.closeCalls != 0 {
				t.Error("store closed although the certificate was returned")
			}
			src.Close()
		})
	}

	// The original functions keep their behaviour: whatever the store returns
	// is accepted.
	t.Run("Default_StillAcceptsSubstringMatch", func(t *testing.T) {
		store := storeReturning(t, leaf)
		b := &win32CertStoreBackend{openFn: mockOpen(store), verifyFn: mockVerifyChain([]*x509.Certificate{leaf})}
		src, err := b.GetCertificate("localhost", StoreLocalMachine)
		if err != nil {
			t.Fatalf("the non-exact backend must keep accepting a substring match: %v", err)
		}
		src.Close()
	})
}

// A background refresh that turns up a different certificate must be dropped
// in exact mode, leaving the cached certificate in service.
func TestCertificateFunc_ExactRefreshRejectsOtherCertificate(t *testing.T) {
	good := namedCert(t, "app.corp.local", time.Now().Add(time.Hour))
	stray := namedCert(t, "old-app.corp.local.example", time.Now().Add(48*time.Hour))

	current := good
	store := &mockWinCertStore{
		certByCommonNameFn: func(string) (*x509.Certificate, any, [][]*x509.Certificate, error) {
			return current, nil, nil, nil
		},
		certKeyFn: func(any) (crypto.Signer, error) { return newFakeSigner(t), nil },
	}
	backend := &win32CertStoreBackend{exact: true, openFn: mockOpen(store), verifyFn: func(leaf *x509.Certificate, _ x509.VerifyOptions) ([][]*x509.Certificate, error) {
		return [][]*x509.Certificate{{leaf}}, nil
	}}

	// A threshold longer than the certificate's remaining life puts every
	// call inside the refresh window.
	getCert, closer, err := newCertificateFunc("app.corp.local", StoreLocalMachine, 24*time.Hour, time.Nanosecond, backend)
	if err != nil {
		t.Fatalf("initial fetch: %v", err)
	}
	current = stray

	if _, err := getCert(&tls.ClientHelloInfo{}); err != nil {
		t.Fatal(err)
	}
	// Close waits for the refresh goroutine started by the call above.
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	served, err := getCert(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(served.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "app.corp.local" {
		t.Errorf("serving %q after a refresh found a non-matching certificate; want the original kept", leaf.Subject.CommonName)
	}
}

// sanOnlyCert returns a certificate with an empty subject that carries its
// names in the subject alternative name extension alone.
func sanOnlyCert(t *testing.T, notAfter time.Time, dnsNames ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.String() != "" {
		t.Fatalf("test certificate has subject %q, want none", cert.Subject)
	}
	return cert
}

// exactBackend is an exact-mode backend over a store holding certs. bad lists
// certificates that fail validation.
func exactBackend(t *testing.T, store *mockWinCertStore, certs []*x509.Certificate, bad ...*x509.Certificate) *win32CertStoreBackend {
	t.Helper()
	store.certs = func() []*x509.Certificate { return certs }
	store.certKeyFn = func(any) (crypto.Signer, error) { return newFakeSigner(t), nil }
	return &win32CertStoreBackend{exact: true, openFn: mockOpen(store), verifyFn: func(leaf *x509.Certificate, _ x509.VerifyOptions) ([][]*x509.Certificate, error) {
		for _, b := range bad {
			if b == leaf {
				return nil, x509.UnknownAuthorityError{}
			}
		}
		return [][]*x509.Certificate{{leaf}}, nil
	}}
}

func TestWin32CertStoreBackend_ExactFindsSANOnlyCertificate(t *testing.T) {
	san := sanOnlyCert(t, time.Now().Add(time.Hour), "api.corp.local", "alias.corp.local")
	other := namedCert(t, "web01.corp.local", time.Now().Add(time.Hour))

	for _, name := range []string{"api.corp.local", "ALIAS.corp.local"} {
		store := &mockWinCertStore{}
		src, err := exactBackend(t, store, []*x509.Certificate{other, san}).GetCertificate(name, StoreLocalMachine)
		if err != nil {
			t.Fatalf("GetCertificate(%q): %v", name, err)
		}
		if src.Certificate.Leaf != san {
			t.Errorf("GetCertificate(%q) returned %q, want the SAN-only certificate", name, src.Certificate.Leaf.Subject)
		}
		src.Close()
	}

	// A certificate with no common name must not answer to an empty name.
	store := &mockWinCertStore{}
	if src, err := exactBackend(t, store, []*x509.Certificate{san}).GetCertificate("", StoreLocalMachine); err == nil {
		src.Close()
		t.Error("an empty name matched a certificate that has no common name")
	}
	// An empty name is refused before the store is opened at all.
	if store.closeCalls != 0 {
		t.Errorf("store Close() called %d times, want 0: the store should never have been opened", store.closeCalls)
	}
}

// A certificate whose subject merely contains the name no longer hides the
// right one behind it.
func TestWin32CertStoreBackend_ExactLooksPastSubstringMatch(t *testing.T) {
	stray := namedCert(t, "notlocalhost.example", time.Now().Add(time.Hour))
	want := namedCert(t, "localhost", time.Now().Add(time.Hour))

	src, err := exactBackend(t, &mockWinCertStore{}, []*x509.Certificate{stray, want}).GetCertificate("localhost", StoreLocalMachine)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if src.Certificate.Leaf != want {
		t.Errorf("got %q, want the certificate named exactly localhost", src.Certificate.Leaf.Subject.CommonName)
	}
}

func TestWin32CertStoreBackend_ExactPrefersLatestUsable(t *testing.T) {
	old := namedCert(t, "app.corp.local", time.Now().Add(time.Hour))
	renewed := sanOnlyCert(t, time.Now().Add(48*time.Hour), "app.corp.local")
	certs := []*x509.Certificate{old, renewed}

	t.Run("LatestExpiryWins", func(t *testing.T) {
		src, err := exactBackend(t, &mockWinCertStore{}, certs).GetCertificate("app.corp.local", StoreLocalMachine)
		if err != nil {
			t.Fatal(err)
		}
		defer src.Close()
		if src.Certificate.Leaf != renewed {
			t.Error("the certificate expiring first was chosen over its renewal")
		}
	})

	t.Run("FallsBackWhenLatestIsUnusable", func(t *testing.T) {
		store := &mockWinCertStore{}
		src, err := exactBackend(t, store, certs, renewed).GetCertificate("app.corp.local", StoreLocalMachine)
		if err != nil {
			t.Fatal(err)
		}
		defer src.Close()
		if src.Certificate.Leaf != old {
			t.Error("want the older certificate when the newer one fails validation")
		}
		if store.closeCalls != 0 {
			t.Error("store closed although a certificate was returned")
		}
	})

	t.Run("AllUnusable", func(t *testing.T) {
		store := &mockWinCertStore{}
		src, err := exactBackend(t, store, certs, old, renewed).GetCertificate("app.corp.local", StoreLocalMachine)
		if err == nil {
			src.Close()
			t.Fatal("expected an error when no matching certificate validates")
		}
		if !strings.Contains(err.Error(), "failed validation") {
			t.Errorf("error %q should carry the validation failure", err)
		}
		if store.closeCalls != 1 {
			t.Errorf("store Close() called %d times, want 1", store.closeCalls)
		}
	})
}
