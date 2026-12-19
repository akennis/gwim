// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package cert

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"unsafe"

	"github.com/akennis/gwim/internal/contract"
	"github.com/google/certtostore"
	"golang.org/x/sys/windows"
)

// storeCert is one certificate found in a store, with the store's own handle
// to it, which CertKey needs to reach the private key.
type storeCert struct {
	leaf *x509.Certificate
	ctx  any
}

// certStoreBackend retrieves a validated, TLS-ready certificate from a backing
// store. The returned CertificateSource must be closed by the caller when no
// longer needed.
type certStoreBackend interface {
	GetCertificate(subject string, store CertStore) (*CertificateSource, error)
}

// winCertStore abstracts the certtostore.WinCertStore operations used by
// win32CertStoreBackend, enabling unit tests to inject in-memory certificate
// lookups without requiring a real Windows certificate store.
//
// The cert context exchanged between CertByCommonName and CertKey is typed as
// any to keep *windows.CertContext out of the interface, limiting the
// Windows-specific type to win32CertStore below.
type winCertStore interface {
	CertByCommonName(cn string) (*x509.Certificate, any, [][]*x509.Certificate, error)
	// CertsMatching returns every certificate in the store that match accepts.
	CertsMatching(match func(*x509.Certificate) bool) ([]storeCert, error)
	CertKey(ctx any) (crypto.Signer, error)
	Close() error
}

// win32CertStore adapts *certtostore.WinCertStore to the winCertStore
// interface, handling the *windows.CertContext type conversion internally.
type win32CertStore struct {
	wcs         *certtostore.WinCertStore
	currentUser bool
	// certCtxs and stores are everything handed out or opened so far; they
	// stay alive until Close because a signer may still be using them.
	certCtxs []*windows.CertContext
	stores   []windows.Handle
}

func (s *win32CertStore) CertByCommonName(cn string) (*x509.Certificate, any, [][]*x509.Certificate, error) {
	cert, ctx, chains, err := s.wcs.CertByCommonName(cn)
	if err != nil && ctx != nil {
		certtostore.FreeCertContext(ctx)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	s.certCtxs = append(s.certCtxs, ctx)
	return cert, ctx, chains, nil
}

// CertsMatching walks the whole "MY" store itself. certtostore can only search
// by a substring of the subject, which cannot find a certificate that carries
// its names in the subject alternative name extension alone, nor look past the
// first hit.
func (s *win32CertStore) CertsMatching(match func(*x509.Certificate) bool) ([]storeCert, error) {
	contract.Require(match != nil, "CertsMatching needs a match function")
	storeName, err := windows.UTF16PtrFromString("MY")
	if err != nil {
		return nil, err
	}
	loc := uint32(windows.CERT_SYSTEM_STORE_LOCAL_MACHINE)
	if s.currentUser {
		loc = windows.CERT_SYSTEM_STORE_CURRENT_USER
	}
	h, err := windows.CertOpenStore(
		windows.CERT_STORE_PROV_SYSTEM,
		0,
		0,
		loc|windows.CERT_STORE_READONLY_FLAG,
		uintptr(unsafe.Pointer(storeName)),
	)
	runtime.KeepAlive(storeName)
	if err != nil {
		return nil, err
	}
	s.stores = append(s.stores, h)

	var found []storeCert
	var ctx *windows.CertContext
	for {
		// Each call frees the context passed in and returns the next one, or
		// nil once the store is exhausted.
		ctx, _ = windows.CertEnumCertificatesInStore(h, ctx)
		if ctx == nil {
			break
		}
		der := make([]byte, ctx.Length)
		copy(der, unsafe.Slice(ctx.EncodedCert, ctx.Length))
		leaf, err := x509.ParseCertificate(der)
		if err != nil || !match(leaf) {
			continue
		}
		// The enumeration frees ctx on its next step; keep a reference.
		dup := windows.CertDuplicateCertificateContext(ctx)
		s.certCtxs = append(s.certCtxs, dup)
		found = append(found, storeCert{leaf: leaf, ctx: dup})
	}
	return found, nil
}

func (s *win32CertStore) CertKey(ctx any) (crypto.Signer, error) {
	certCtx, ok := ctx.(*windows.CertContext)
	if !ok || certCtx == nil {
		return nil, fmt.Errorf("no store context for the certificate (got %T)", ctx)
	}
	return s.wcs.CertKey(certCtx)
}

func (s *win32CertStore) Close() error {
	for _, ctx := range s.certCtxs {
		certtostore.FreeCertContext(ctx)
	}
	s.certCtxs = nil
	for _, h := range s.stores {
		windows.CertCloseStore(h, 0)
	}
	s.stores = nil
	return s.wcs.Close()
}

// storeOpener is the function signature for opening a Windows certificate
// store. The indirection allows unit tests to supply a mock store.
type storeOpener func(certtostore.WinCertStoreOptions) (winCertStore, error)

// certVerifier abstracts x509.Certificate.Verify, enabling unit tests to
// control the validated chain without hitting the Windows CryptoAPI.
type certVerifier func(*x509.Certificate, x509.VerifyOptions) ([][]*x509.Certificate, error)

// win32CertStoreBackend implements certStoreBackend using the Windows
// certificate store via certtostore. openFn and verifyFn are nil in production;
// tests set them to inject mock stores and chains.
//
// exact makes GetCertificate look through the whole store for certificates
// whose common name or DNS names include the requested subject exactly.
// Without it the store's own search applies, which is a substring match on
// the whole subject that returns the first hit.
type win32CertStoreBackend struct {
	openFn   storeOpener
	verifyFn certVerifier
	exact    bool
}

// certMatchesSubject reports whether subject is, ignoring case, exactly the
// certificate's common name or one of its DNS names.
func certMatchesSubject(leaf *x509.Certificate, subject string) bool {
	// A certificate with no common name must not match an empty request.
	if subject == "" {
		return false
	}
	if strings.EqualFold(leaf.Subject.CommonName, subject) {
		return true
	}
	for _, name := range leaf.DNSNames {
		if strings.EqualFold(name, subject) {
			return true
		}
	}
	return false
}

func (b *win32CertStoreBackend) open(opts certtostore.WinCertStoreOptions) (winCertStore, error) {
	if b.openFn != nil {
		return b.openFn(opts)
	}
	wcs, err := certtostore.OpenWinCertStoreWithOptions(opts)
	if err != nil {
		return nil, err
	}
	return &win32CertStore{wcs: wcs, currentUser: opts.CurrentUser}, nil
}

func (b *win32CertStoreBackend) verify(leaf *x509.Certificate, opts x509.VerifyOptions) ([][]*x509.Certificate, error) {
	if b.verifyFn != nil {
		return b.verifyFn(leaf, opts)
	}
	return leaf.Verify(opts)
}

// GetCertificate retrieves the certificate with the given subject from the
// Windows certificate store identified by store, validates it, and returns a
// CertificateSource. The caller must call Close on the returned source.
func (b *win32CertStoreBackend) GetCertificate(subject string, store CertStore) (*CertificateSource, error) {
	if err := store.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(subject) == "" {
		return nil, fmt.Errorf("cert: a certificate subject is required")
	}
	fromCurrentUser := store == StoreCurrentUser
	storeName := "LocalMachine"
	if fromCurrentUser {
		storeName = "CurrentUser"
	}

	wcs, err := b.open(certtostore.WinCertStoreOptions{
		CurrentUser: fromCurrentUser,
		StoreFlags:  certtostore.CertStoreReadOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open %s cert store: %w", storeName, err)
	}

	if b.exact {
		return b.getExact(wcs, subject, storeName)
	}

	// The store search is a case-insensitive substring match on the whole
	// subject and returns the first hit, so "localhost" also finds a
	// certificate issued to "notlocalhost.example".
	leaf, ctx, _, err := wcs.CertByCommonName(subject)
	if err != nil {
		wcs.Close()
		return nil, fmt.Errorf("certificate with subject %q not found in %s: %w", subject, storeName, err)
	}
	src, err := b.load(wcs, leaf, ctx, subject, storeName)
	if err != nil {
		wcs.Close()
		return nil, err
	}
	return src, nil
}

// getExact finds the certificate named subject by looking at every
// certificate in the store, so it finds one that has no subject at all and
// carries the name as a DNS name only, and is not thrown by another
// certificate whose subject merely contains the name. When several
// certificates carry the name - a renewed one beside the one it replaces -
// the one that expires last is used, falling back to the next if it does not
// validate or its private key cannot be reached.
func (b *win32CertStoreBackend) getExact(wcs winCertStore, subject, storeName string) (*CertificateSource, error) {
	found, err := wcs.CertsMatching(func(leaf *x509.Certificate) bool {
		return certMatchesSubject(leaf, subject)
	})
	if err != nil {
		wcs.Close()
		return nil, fmt.Errorf("failed to search %s for certificate %q: %w", storeName, subject, err)
	}
	if len(found) == 0 {
		wcs.Close()
		return nil, fmt.Errorf("no certificate in %s has %q as its common name or as one of its DNS names; names are compared in full, not as substrings", storeName, subject)
	}
	sort.SliceStable(found, func(i, j int) bool {
		return found[i].leaf.NotAfter.After(found[j].leaf.NotAfter)
	})
	if contract.Expensive {
		for i, c := range found {
			contract.Invariant(c.leaf != nil && certMatchesSubject(c.leaf, subject), "store returned a certificate the match refused")
			contract.Invariant(i == 0 || !c.leaf.NotAfter.After(found[i-1].leaf.NotAfter), "candidates are not ordered latest expiry first")
		}
	}

	var firstErr error
	for _, c := range found {
		src, err := b.load(wcs, c.leaf, c.ctx, subject, storeName)
		if err == nil {
			return src, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	wcs.Close()
	if len(found) > 1 {
		return nil, fmt.Errorf("none of the %d certificates named %q in %s can be used; the one expiring last: %w", len(found), subject, storeName, firstErr)
	}
	return nil, firstErr
}

// load validates leaf and pairs it with its private key. It never closes wcs:
// on success the returned source owns it, on failure the caller decides.
func (b *win32CertStoreBackend) load(wcs winCertStore, leaf *x509.Certificate, ctx any, subject, storeName string) (*CertificateSource, error) {
	contract.Require(wcs != nil, "load needs the store the certificate came from")
	if leaf == nil {
		return nil, fmt.Errorf("certificate %q in %s: the store returned no certificate", subject, storeName)
	}
	// Validate the certificate: checks expiry, EKU (ServerAuth), and chain integrity.
	// x509.Verify uses the Windows certificate verification API on Windows, which
	// resolves and validates the full issuer chain from the system store.
	chains, err := b.verify(leaf, x509.VerifyOptions{
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return nil, fmt.Errorf("certificate %q in %s failed validation: %w", subject, storeName, err)
	}

	// Build the DER-encoded chain for tls.Certificate: leaf + any intermediates.
	// The root CA is excluded — clients are expected to have it in their trust store.
	// What is served must be the certificate that was validated: a chain
	// that does not start with it validated something else.
	if len(chains) == 0 || len(chains[0]) == 0 || !chains[0][0].Equal(leaf) {
		return nil, fmt.Errorf("certificate %q in %s: validation did not return a chain for this certificate", subject, storeName)
	}
	chain := chains[0]
	// Exclude the root CA; for self-signed certs include at least the leaf.
	rawLen := max(len(chain)-1, 1)
	rawChain := make([][]byte, rawLen)
	for i := range rawLen {
		rawChain[i] = chain[i].Raw
	}
	contract.Ensure(len(rawChain) >= 1 && len(rawChain) <= len(chain), "served chain length out of range")

	// NOTE: wcs and ctx are intentionally kept open. The signer returned by
	// CertKey holds a reference to the Windows key provider, which requires
	// both the store handle and the cert context to remain alive for signing
	// operations. They are released when Close is called on the returned source.
	signer, err := wcs.CertKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to acquire private key for %q in %s: %w%s", subject, storeName, err, legacyKeyHint(err))
	}

	return &CertificateSource{
		Certificate: tls.Certificate{
			Certificate: rawChain,
			PrivateKey:  signer,
			// Saves crypto/tls and channel binding a parse on every handshake.
			Leaf: chain[0],
		},
		wcs: wcs,
	}, nil
}

// legacyKeyHint returns actionable guidance to append to a CertKey error when
// the error indicates the certificate's private key is held by a legacy
// CryptoAPI CSP rather than a CNG Key Storage Provider. certtostore only
// supports CNG keys and surfaces legacy keys with errors such as "CNG key was
// empty" or "unable to locate CNG key". Returns "" for any other error.
func legacyKeyHint(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if strings.Contains(msg, "CNG key was empty") || strings.Contains(msg, "unable to locate CNG key") {
		return ` (the private key is stored with a legacy CryptoAPI CSP; this` +
			` library requires a CNG Key Storage Provider key — re-import the PFX` +
			` with PowerShell Import-PfxCertificate (it targets the CNG "Microsoft` +
			` Software Key Storage Provider" by default), or re-enroll from a` +
			` template whose Cryptography setting is "Key Storage Provider", not` +
			` "Legacy Cryptographic Service Provider". Do not pass certutil -csp a` +
			` KSP name; that path expects a CSP provider type and fails with` +
			` NTE_PROV_TYPE_NOT_DEF)`
	}
	return ""
}
