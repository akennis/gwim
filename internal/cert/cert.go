// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package cert

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akennis/gwim/internal/contract"
)

// CertStore identifies which Windows certificate store to search.
type CertStore int

const (
	// StoreLocalMachine searches the LocalMachine certificate store.
	StoreLocalMachine CertStore = iota
	// StoreCurrentUser searches the CurrentUser certificate store.
	StoreCurrentUser
)

// Validate reports an error for a CertStore that is not one of the defined
// constants, rather than letting it fall back to the LocalMachine store.
func (s CertStore) Validate() error {
	switch s {
	case StoreLocalMachine, StoreCurrentUser:
		return nil
	}
	return fmt.Errorf("cert: unknown certificate store %d", int(s))
}

// CertificateSource holds a TLS certificate retrieved from the Windows store along
// with the underlying store handles required to keep the private key signer valid.
// Call Close when the certificate is no longer needed (e.g. on server shutdown).
type CertificateSource struct {
	// Certificate is the validated tls.Certificate, ready for use in tls.Config.
	Certificate tls.Certificate
	wcs         winCertStore
}

// Close releases the Windows certificate store handles held by this source.
// It is a no-op if the source was not backed by a real store (e.g. in tests).
func (cs *CertificateSource) Close() error {
	if cs.wcs == nil {
		return nil
	}
	return cs.wcs.Close()
}

// GetWin32Cert retrieves a certificate from the Windows certificate store by
// Common Name and returns a CertificateSource.
//
// The certificate is validated before being returned: it must not be expired and
// must carry the ExtKeyUsageServerAuth extended key usage. The returned
// tls.Certificate includes the full chain (leaf + intermediates, no root).
//
// The caller must call Close on the returned CertificateSource when it is no
// longer needed (e.g. on server shutdown) to release Windows store handles.
//
// For servers that need zero-downtime certificate rotation, use GetCertificateFunc
// instead of calling GetWin32Cert once at startup.
func GetWin32Cert(subject string, store CertStore) (*CertificateSource, error) {
	return (&win32CertStoreBackend{}).GetCertificate(subject, store)
}

// GetWin32CertExact finds a certificate by exact name: subject must be the
// certificate's common name or one of its DNS names, compared in full and
// case-insensitively. Every certificate in the store is considered, so a
// certificate with no subject that carries its names only as subject
// alternative names is found, and one whose subject merely contains the name
// is ignored.
//
// When several certificates carry the name - a renewed certificate beside the
// one it replaces - the one that expires last is used; if it does not pass
// validation or its private key cannot be reached, the next is tried.
// GetWin32Cert instead accepts whatever certificate the store's substring
// search of the subject returns first.
func GetWin32CertExact(subject string, store CertStore) (*CertificateSource, error) {
	return (&win32CertStoreBackend{exact: true}).GetCertificate(subject, store)
}

// cachedCert pairs a CertificateSource with its parsed leaf expiry so that
// both values are always read and written together as a single atomic unit.
type cachedCert struct {
	source *CertificateSource
	expiry time.Time
}

// certCloser implements io.Closer and releases all certificate sources: the
// currently-cached one and any that were rotated out during the server's
// lifetime. It is intended to be called on server shutdown, after active
// connections have drained (e.g. after http.Server.Shutdown returns).
type certCloser struct {
	cached  *atomic.Pointer[cachedCert]
	mu      *sync.Mutex
	retired *[]*CertificateSource
	wg      *sync.WaitGroup
	// closed, guarded by mu, is set by the first Close. Every source is
	// closed exactly once - a second Close would free the Windows handles
	// again - and no refresh starts after it.
	closed bool
}

// startRefresh registers a background refresh with the closer and reports
// whether it may run. It is false once Close has begun, so a refresh can
// never add itself to wg while Close waits on it, nor publish a source
// after Close has released them all.
func (c *certCloser) startRefresh() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.wg.Add(1)
	return true
}

func (c *certCloser) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()

	// Block until all in-flight background refresh goroutines have finished.
	// Without this, a goroutine that completes its fetch after Close returns
	// would publish a new CertificateSource into cached, and
	// that source would never be closed, leaking the Windows store handle.
	c.wg.Wait()

	c.mu.Lock()
	retired := *c.retired
	c.mu.Unlock()

	var errs []error
	for _, old := range retired {
		if err := old.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if cc := c.cached.Load(); cc != nil {
		if err := cc.source.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// GetCertificateFunc fetches the named certificate from the Windows store
// immediately at call time, returning an error if that initial fetch fails so
// that servers can abort startup before accepting any requests. On success it
// returns a tls.Config.GetCertificate callback that serves the cached
// certificate and transparently refreshes it when the certificate is within
// refreshThreshold of expiry, enabling zero-downtime certificate rotation.
//
// refreshThreshold controls how far before expiry a background refresh is
// triggered. The refresh runs in a separate goroutine so that in-flight
// requests are never blocked waiting for the store: the cached certificate
// (stale but still valid) is served until the background fetch completes.
//
// retryInterval is the minimum time between refresh attempts. If the store is
// unavailable (e.g. the certificate has not yet been renewed), requests within
// the refresh window would otherwise trigger a new goroutine on every call.
// retryInterval prevents that by rate-limiting attempts: a new goroutine is
// only launched if at least retryInterval has elapsed since the last attempt.
// At most one refresh goroutine runs per interval even under concurrent load.
//
// The returned io.Closer releases the Windows store handles held by the
// currently-cached certificate. It should be called after the server has
// finished draining connections (e.g. after http.Server.Shutdown returns).
//
// The callback is safe for concurrent use. Both the hot path (cache hit) and
// the refresh-pending path perform only atomic loads — no mutex is ever held
// on the request path.
func GetCertificateFunc(subject string, store CertStore, refreshThreshold, retryInterval time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), io.Closer, error) {
	if err := validateRefresh(refreshThreshold, retryInterval); err != nil {
		return nil, nil, err
	}
	return newCertificateFunc(subject, store, refreshThreshold, retryInterval, &win32CertStoreBackend{})
}

// GetCertificateFuncExact is GetCertificateFunc with the exact name lookup
// described on GetWin32CertExact, used for the initial fetch and for every
// background refresh.
func GetCertificateFuncExact(subject string, store CertStore, refreshThreshold, retryInterval time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), io.Closer, error) {
	if err := validateRefresh(refreshThreshold, retryInterval); err != nil {
		return nil, nil, err
	}
	return newCertificateFunc(subject, store, refreshThreshold, retryInterval, &win32CertStoreBackend{exact: true})
}

// validateRefresh checks the refresh timing a caller passes to
// GetCertificateFunc. A negative threshold would keep serving a certificate
// past its expiry without ever refreshing it, and a retry interval that is
// not positive would start a refresh on every handshake inside the window.
func validateRefresh(refreshThreshold, retryInterval time.Duration) error {
	if refreshThreshold < 0 {
		return fmt.Errorf("cert: refresh threshold must not be negative, got %v", refreshThreshold)
	}
	if retryInterval <= 0 {
		return fmt.Errorf("cert: retry interval must be positive, got %v", retryInterval)
	}
	return nil
}

// newCertificateFunc is the testable core of GetCertificateFunc. It accepts a
// certStoreBackend so that unit tests can inject in-memory certificates.
func newCertificateFunc(subject string, store CertStore, refreshThreshold, retryInterval time.Duration, backend certStoreBackend) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), io.Closer, error) {
	// Eagerly fetch the certificate now so that configuration errors (wrong
	// subject, missing cert, validation failure) are surfaced at startup rather
	// than on the first TLS handshake.
	contract.Require(backend != nil, "newCertificateFunc needs a backend")
	initial, err := backend.GetCertificate(subject, store)
	if err != nil {
		return nil, nil, err
	}
	if initial == nil || len(initial.Certificate.Certificate) == 0 {
		if initial != nil {
			initial.Close()
		}
		return nil, nil, fmt.Errorf("cert: the store returned no certificate for %q", subject)
	}
	leaf, err := x509.ParseCertificate(initial.Certificate.Certificate[0])
	if err != nil {
		initial.Close()
		return nil, nil, fmt.Errorf("cert: failed to parse leaf for %q: %w", subject, err)
	}

	var (
		cached      atomic.Pointer[cachedCert]
		lastAttempt atomic.Int64 // Unix nanoseconds of the last refresh attempt; 0 = never attempted
		retiredMu   sync.Mutex
		retired     []*CertificateSource
		refreshWg   sync.WaitGroup
	)
	cached.Store(&cachedCert{source: initial, expiry: leaf.NotAfter})
	closer := &certCloser{cached: &cached, mu: &retiredMu, retired: &retired, wg: &refreshWg}

	// publish puts fresh in service if it expires later than the certificate
	// being served, and retires the one it replaces. Otherwise fresh is the
	// same certificate found again - the renewal is not in the store yet -
	// or an older one, and it is closed at once: keeping each of those until
	// shutdown would hold another set of store handles every retryInterval.
	//
	// The served expiry therefore only ever moves forward. The swap is a
	// compare-and-swap so that two overlapping refreshes cannot undo that.
	publish := func(fresh *CertificateSource, expiry time.Time) {
		next := &cachedCert{source: fresh, expiry: expiry}
		for {
			old := cached.Load()
			contract.Invariant(old != nil, "certificate cache emptied after construction")
			if !expiry.After(old.expiry) {
				if fresh != old.source {
					fresh.Close()
				}
				return
			}
			if cached.CompareAndSwap(old, next) {
				// The old source is not closed here: in-flight TLS sessions may
				// still hold its private key signer. Close releases it.
				retiredMu.Lock()
				retired = append(retired, old.source)
				retiredMu.Unlock()
				return
			}
		}
	}

	getCert := func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
		c := cached.Load()

		// Hot path: cert is fresh — return immediately without any synchronisation.
		if c != nil && time.Until(c.expiry) >= refreshThreshold {
			return &c.source.Certificate, nil
		}

		// Within the refresh window: fire a background refresh if at least
		// retryInterval has elapsed since the last attempt. The CAS ensures at
		// most one goroutine is launched per interval even under concurrent load,
		// so a temporarily unavailable store does not cause a goroutine storm.
		now := time.Now().UnixNano()
		last := lastAttempt.Load()
		if now-last >= retryInterval.Nanoseconds() && lastAttempt.CompareAndSwap(last, now) && closer.startRefresh() {
			go func() {
				defer refreshWg.Done()
				// This goroutine belongs to no request: a contract violation
				// here would end the whole process. Treat it as a failed
				// refresh - the cached certificate stays in service.
				defer func() { _ = contract.AsViolation(recover()) }()

				fresh, err := backend.GetCertificate(subject, store)
				if err != nil {
					// Keep serving the cached cert; the next interval will retry.
					return
				}
				if fresh == nil || len(fresh.Certificate.Certificate) == 0 {
					if fresh != nil {
						fresh.Close()
					}
					return
				}

				// Parse the leaf once to cache its expiry. The cert bytes are
				// guaranteed valid — GetWin32Cert already called x509.Verify.
				freshLeaf, err := x509.ParseCertificate(fresh.Certificate.Certificate[0])
				if err != nil {
					// Keep serving the cached cert; the next interval will retry.
					fresh.Close()
					return
				}

				publish(fresh, freshLeaf.NotAfter)
			}()
		}

		// Serve the current cert (may be near expiry) while the refresh runs.
		if c != nil {
			return &c.source.Certificate, nil
		}
		return nil, fmt.Errorf("cert: no certificate available for %q", subject)
	}

	return getCert, closer, nil
}
