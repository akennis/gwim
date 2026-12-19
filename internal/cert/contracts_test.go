// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package cert

import (
	"crypto/tls"
	"crypto/x509"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akennis/gwim/internal/contract"
	"github.com/google/certtostore"
)

func TestGetCertificateFunc_RejectsBadRefreshTiming(t *testing.T) {
	for _, tt := range []struct{ threshold, retry time.Duration }{
		{-time.Second, time.Minute}, // would serve past expiry without refreshing
		{time.Hour, 0},              // would refresh on every handshake
		{time.Hour, -time.Minute},
	} {
		for name, f := range map[string]func(string, CertStore, time.Duration, time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), any, error){
			"GetCertificateFunc": func(s string, st CertStore, a, b time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), any, error) {
				return GetCertificateFunc(s, st, a, b)
			},
			"GetCertificateFuncExact": func(s string, st CertStore, a, b time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), any, error) {
				return GetCertificateFuncExact(s, st, a, b)
			},
		} {
			getCert, closer, err := f("anything", StoreLocalMachine, tt.threshold, tt.retry)
			if err == nil || getCert != nil || closer != nil {
				t.Errorf("%s(threshold %v, retry %v) accepted", name, tt.threshold, tt.retry)
			}
		}
	}
}

func TestCertStore_Validate(t *testing.T) {
	for _, s := range []CertStore{StoreLocalMachine, StoreCurrentUser} {
		if err := s.Validate(); err != nil {
			t.Errorf("store %d: %v", s, err)
		}
	}
	for _, s := range []CertStore{-1, 2, 42} {
		if err := s.Validate(); err == nil {
			t.Errorf("store %d accepted", s)
		}
	}
}

// An unknown store or an empty subject is refused before any store is
// opened, instead of falling back to LocalMachine or searching for "".
func TestBackend_RefusesBadArgumentsBeforeOpening(t *testing.T) {
	for _, tt := range []struct {
		subject string
		store   CertStore
	}{{"app.corp.local", CertStore(7)}, {"", StoreLocalMachine}, {"   ", StoreCurrentUser}} {
		opened := false
		b := &win32CertStoreBackend{openFn: func(certtostore.WinCertStoreOptions) (winCertStore, error) {
			opened = true
			return &mockWinCertStore{}, nil
		}}
		if _, err := b.GetCertificate(tt.subject, tt.store); err == nil {
			t.Errorf("GetCertificate(%q, %d) succeeded", tt.subject, tt.store)
		}
		if opened {
			t.Errorf("GetCertificate(%q, %d) opened a store", tt.subject, tt.store)
		}
	}
}

// The certificate served must be the one that was validated.
func TestLoad_ChainMustStartWithTheCertificate(t *testing.T) {
	leaf := newFakeX509Cert(t, time.Now().Add(time.Hour))
	other := newFakeX509Cert(t, time.Now().Add(time.Hour))
	for name, chains := range map[string][][]*x509.Certificate{
		"no chains":      nil,
		"empty chain":    {{}},
		"someone else's": {{other}},
	} {
		mock := &mockWinCertStore{
			certByCommonNameFn: func(string) (*x509.Certificate, any, [][]*x509.Certificate, error) { return leaf, nil, nil, nil },
		}
		b := &win32CertStoreBackend{openFn: mockOpen(mock), verifyFn: func(*x509.Certificate, x509.VerifyOptions) ([][]*x509.Certificate, error) {
			return chains, nil
		}}
		if src, err := b.GetCertificate("test", StoreLocalMachine); err == nil {
			src.Close()
			t.Errorf("%s: a certificate was served", name)
		}
		if mock.closeCalls != 1 {
			t.Errorf("%s: store closed %d times, want 1", name, mock.closeCalls)
		}
	}
}

// sourceWith returns a source serving leaf, backed by its own mock store so
// that its Close calls can be counted.
func sourceWith(t *testing.T, notAfter time.Time) (*CertificateSource, *mockWinCertStore) {
	t.Helper()
	src := newFakeCertSource(t, notAfter)
	store := &mockWinCertStore{}
	src.wcs = store
	return src, store
}

// refreshUntil calls getCert until the backend has been asked for n
// certificates in total, then closes everything.
func refreshUntil(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error), calls *atomic.Int32, n int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d fetches happened", calls.Load(), n)
		}
		if _, err := getCert(nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
}

// Until the renewed certificate is in the store, every refresh finds the
// certificate already being served. Each of those must be closed at once -
// retiring them until shutdown would hold another set of store handles for
// every retry interval of the refresh window.
func TestRefresh_SameCertificateIsClosedNotRetired(t *testing.T) {
	expiry := time.Now().Add(30 * time.Minute)
	initial, initialStore := sourceWith(t, expiry)

	var mu sync.Mutex
	var refetched []*mockWinCertStore
	var calls atomic.Int32
	backend := &mockCertStoreBackend{getCertFn: func(string, CertStore) (*CertificateSource, error) {
		if calls.Add(1) == 1 {
			return initial, nil
		}
		// The same certificate again, through a new store handle.
		again := &CertificateSource{Certificate: initial.Certificate}
		store := &mockWinCertStore{}
		again.wcs = store
		mu.Lock()
		refetched = append(refetched, store)
		mu.Unlock()
		return again, nil
	}}

	getCert, closer, err := newCertificateFunc("test", StoreLocalMachine, time.Hour, time.Nanosecond, backend)
	if err != nil {
		t.Fatal(err)
	}
	refreshUntil(t, getCert, &calls, 6)
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}

	if n := len(*closer.(*certCloser).retired); n != 0 {
		t.Errorf("%d sources retired, want none: nothing newer was found", n)
	}
	if initialStore.closeCalls != 1 {
		t.Errorf("served source closed %d times, want 1", initialStore.closeCalls)
	}
	mu.Lock()
	defer mu.Unlock()
	for i, s := range refetched {
		if s.closeCalls != 1 {
			t.Errorf("refetched source %d closed %d times, want 1", i, s.closeCalls)
		}
	}
}

// The served certificate's expiry only moves forward: a refresh that finds
// an older certificate leaves the newer one in service.
func TestRefresh_NeverGoesBackToAnOlderCertificate(t *testing.T) {
	initial, _ := sourceWith(t, time.Now().Add(30*time.Minute))
	older, olderStore := sourceWith(t, time.Now().Add(10*time.Minute))
	var calls atomic.Int32
	backend := &mockCertStoreBackend{getCertFn: func(string, CertStore) (*CertificateSource, error) {
		if calls.Add(1) == 1 {
			return initial, nil
		}
		return older, nil
	}}
	getCert, closer, err := newCertificateFunc("test", StoreLocalMachine, time.Hour, time.Hour, backend)
	if err != nil {
		t.Fatal(err)
	}
	refreshUntil(t, getCert, &calls, 2)
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	if got, _ := getCert(nil); got != &initial.Certificate {
		t.Error("an older certificate replaced the one being served")
	}
	if olderStore.closeCalls != 1 {
		t.Errorf("older source closed %d times, want 1", olderStore.closeCalls)
	}
}

// Close releases every source exactly once however often it is called, and
// no refresh starts after it.
func TestCertCloser_CloseOnceAndNoRefreshAfter(t *testing.T) {
	initial, store := sourceWith(t, time.Now().Add(30*time.Minute))
	var calls atomic.Int32
	backend := &mockCertStoreBackend{getCertFn: func(string, CertStore) (*CertificateSource, error) {
		calls.Add(1)
		return initial, nil
	}}
	getCert, closer, err := newCertificateFunc("test", StoreLocalMachine, time.Hour, time.Nanosecond, backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if store.closeCalls != 1 {
		t.Errorf("source closed %d times, want 1", store.closeCalls)
	}
	for range 5 {
		if _, err := getCert(nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("%d fetches, want only the initial one: refreshes ran after Close", n)
	}
}

// A refresh runs on a goroutine no caller waits on; a contract violation in
// it must not end the process, and the cached certificate stays in service.
func TestRefresh_ViolationKeepsCachedCertificate(t *testing.T) {
	initial, _ := sourceWith(t, time.Now().Add(30*time.Minute))
	var calls atomic.Int32
	backend := &mockCertStoreBackend{getCertFn: func(string, CertStore) (*CertificateSource, error) {
		if calls.Add(1) == 1 {
			return initial, nil
		}
		contract.Invariant(false, "broken on purpose")
		return nil, nil
	}}
	getCert, closer, err := newCertificateFunc("test", StoreLocalMachine, time.Hour, time.Hour, backend)
	if err != nil {
		t.Fatal(err)
	}
	refreshUntil(t, getCert, &calls, 2)
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := getCert(nil); err != nil || got != &initial.Certificate {
		t.Errorf("getCert = %v, %v; want the cached certificate", got, err)
	}
}

func TestNewCertificateFunc_EmptySourceRefused(t *testing.T) {
	store := &mockWinCertStore{}
	backend := &mockCertStoreBackend{getCertFn: func(string, CertStore) (*CertificateSource, error) {
		return &CertificateSource{wcs: store}, nil
	}}
	if _, _, err := newCertificateFunc("test", StoreLocalMachine, time.Hour, time.Hour, backend); err == nil {
		t.Fatal("a source with no certificate was accepted")
	}
	if store.closeCalls != 1 {
		t.Errorf("empty source closed %d times, want 1", store.closeCalls)
	}
}
