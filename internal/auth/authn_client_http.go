// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/akennis/gwim/internal/contract"
	"github.com/alexbrainman/sspi"
	spnego "github.com/alexbrainman/sspi/negotiate"
	"github.com/alexbrainman/sspi/ntlm"
)

// debugf emits a log line when the environment variable GWIM_DEBUG is set.
func debugf(format string, args ...any) {
	if os.Getenv("GWIM_DEBUG") != "" {
		log.Printf("[gwim] "+format, args...)
	}
}

// tokenKind returns a human-readable label for an authentication token so that
// debug output makes it obvious whether the transport is sending Kerberos,
// SPNEGO, or NTLM.
func tokenKind(token []byte) string {
	if len(token) == 0 {
		return "empty"
	}
	if len(token) >= 8 && string(token[:7]) == "NTLMSSP" {
		return fmt.Sprintf("NTLM(%d bytes)", len(token))
	}
	if token[0] == 0x60 {
		return fmt.Sprintf("SPNEGO(%d bytes)", len(token))
	}
	return fmt.Sprintf("unknown(0x%02x, %d bytes)", token[0], len(token))
}

// maxClientAuthLegs bounds the token exchanges in a single handshake. Kerberos
// completes in one leg and NTLM in two, so anything beyond this is a
// misbehaving server rather than a legitimate negotiation.
const maxClientAuthLegs = 4

// drainLimit caps how much of a discarded response body is read before the
// connection is returned to the pool.
const drainLimit = 64 << 10

// clientSecurityContext is the subset of the SSPI client contexts used by the
// transport, extracted so the handshake can be exercised without SSPI.
type clientSecurityContext interface {
	// Update consumes a token from the server and returns the next token to
	// send, or nil when the handshake produces nothing further. done reports
	// whether the security package considers the context complete
	// (SEC_E_OK); on the final leg of a mutually authenticated exchange that,
	// not the absence of an error, is what proves the server's identity.
	Update(token []byte) (done bool, next []byte, err error)
	Release() error
}

// clientSecurityProvider starts one handshake and names the HTTP
// authentication scheme its tokens belong to.
type clientSecurityProvider interface {
	NewContext() (clientSecurityContext, []byte, error)
	Scheme() string
}

// --- SPNEGO (Kerberos) ---

type spnegoProvider struct {
	creds *sspi.Credentials
	spn   string
}

func (p *spnegoProvider) NewContext() (clientSecurityContext, []byte, error) {
	return p.NewBoundContext(nil)
}

// NewBoundContext starts a handshake whose tokens carry the channel bindings
// cbt. An empty cbt means no binding: the sspi library's own path, exactly as
// before channel binding existed.
func (p *spnegoProvider) NewBoundContext(cbt []byte) (clientSecurityContext, []byte, error) {
	if len(cbt) == 0 {
		cc, token, err := spnego.NewClientContext(p.creds, p.spn)
		if err != nil {
			return nil, nil, err
		}
		return &spnegoContext{ClientContext: cc}, token, nil
	}
	cc, token, err := newSpnegoCBTContext(p.creds, p.spn, cbt)
	if err != nil {
		return nil, nil, err
	}
	return cc, token, nil
}

func (p *spnegoProvider) Scheme() string { return negotiate }

// spnegoContext adapts the SPNEGO ClientContext to the interface. Its
// completion flag is passed through: mid-handshake the server's challenges
// decide whether another leg is sent, but on the final leg the transport
// requires completion as proof of mutual authentication.
type spnegoContext struct {
	*spnego.ClientContext
}

func (c *spnegoContext) Update(token []byte) (bool, []byte, error) {
	return c.ClientContext.Update(token)
}

// --- SPNEGO (Kerberos) with channel binding token (CBT) ---

// channelBoundProvider is a clientSecurityProvider that can bind a handshake
// to the TLS connection its first token is sent on.
type channelBoundProvider interface {
	// NewBoundContext is NewContext with the channel bindings the tokens must
	// carry. An empty cbt starts an unbound handshake.
	NewBoundContext(cbt []byte) (clientSecurityContext, []byte, error)
}

// spnegoCBTContext is a Negotiate client context whose tokens carry a channel
// binding token. The negotiate package's ClientContext cannot supply a
// SECBUFFER_CHANNEL_BINDINGS buffer, so the tokens are exchanged with SSPI
// directly. Whichever mechanism Negotiate settles on - Kerberos, or NTLM when
// Kerberos is not available - places the binding in its own token.
type spnegoCBTContext struct {
	sctxt  *sspi.Context
	target *uint16
	cbt    []byte
}

// newSpnegoCBTContext starts a Negotiate handshake with spn, bound to cbt,
// and returns the first token.
func newSpnegoCBTContext(creds *sspi.Credentials, spn string, cbt []byte) (*spnegoCBTContext, []byte, error) {
	target, err := syscall.UTF16PtrFromString(spn)
	if err != nil {
		return nil, nil, err
	}
	c := &spnegoCBTContext{sctxt: sspi.NewClientContext(creds, sspi.ISC_REQ_CONNECTION), target: target, cbt: cbt}
	done, token, err := c.step(nil)
	if err == nil {
		err = checkNegotiateStep(done, len(token), true)
	}
	if err != nil {
		_ = c.Release()
		return nil, nil, err
	}
	return c, token, nil
}

// checkNegotiateStep applies the negotiate package's rules to one step of a
// Negotiate handshake that is driven directly through SSPI, so that the bound
// context is held to the same standard as the unbound one. The first step must
// leave the handshake open and produce a token. After that, a step that does
// not complete the context must produce a token too. Otherwise a server token
// that leaves the context half-done would pass as a completed exchange - and,
// on the final leg, as proof of mutual authentication.
func checkNegotiateStep(done bool, n int, first bool) error {
	switch {
	case first && done:
		return errors.New("negotiate authentication should not be completed yet")
	case first && n == 0:
		return errors.New("negotiate token should not be empty")
	case !done && n == 0:
		return errors.New("negotiate token should not be empty")
	}
	return nil
}

// Update hands SSPI the server's token together with the channel bindings and
// returns the next token, which is empty once the exchange has nothing more to
// send. The bindings go in on every call: Kerberos reads them on the first,
// NTLM on the one that answers the server's challenge. A step that neither
// completes the context nor produces a token is an error. Whether the step
// completed the context is reported to the caller.
func (c *spnegoCBTContext) Update(token []byte) (bool, []byte, error) {
	done, out, err := c.step(token)
	if err != nil {
		return false, nil, err
	}
	if err := checkNegotiateStep(done, len(out), false); err != nil {
		return false, nil, err
	}
	return done, out, nil
}

// step runs one InitializeSecurityContext call and reports whether it
// completed the context (SEC_E_OK), the same way the sspi library's own
// UpdateContext does, along with the token produced.
func (c *spnegoCBTContext) step(token []byte) (done bool, out []byte, err error) {
	pkg, err := spnego.GetPackageInfo()
	if err != nil {
		return false, nil, err
	}
	out = make([]byte, pkg.MaxToken)
	var outBuf [1]sspi.SecBuffer
	outBuf[0].Set(sspi.SECBUFFER_TOKEN, out)
	outDesc := &sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: 1, Buffers: &outBuf[0]}

	switch ret := c.sctxt.Update(c.target, outDesc, tokenInput(token, c.cbt)); ret {
	case sspi.SEC_E_OK:
		done = true
	case sspi.SEC_I_CONTINUE_NEEDED:
	case sspi.SEC_I_COMPLETE_NEEDED, sspi.SEC_I_COMPLETE_AND_CONTINUE:
		if r := sspi.CompleteAuthToken(c.sctxt.Handle, outDesc); r != sspi.SEC_E_OK {
			return false, nil, r
		}
	default:
		return false, nil, ret
	}
	if out, err = sspiToken(out, outBuf[0].BufferSize); err != nil {
		return false, nil, err
	}
	return done, out, nil
}

func (c *spnegoCBTContext) Release() error {
	return c.sctxt.Release()
}

// connLeaf returns the server certificate presented on c, or nil when c is
// not a TLS connection.
func connLeaf(c net.Conn) *x509.Certificate {
	tc, ok := c.(interface{ ConnectionState() tls.ConnectionState })
	if !ok {
		return nil
	}
	if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
		return certs[0]
	}
	return nil
}

// --- NTLM with channel binding token (CBT) ---

// certCapture stores the TLS server certificate observed on the responses of
// the request being authenticated; ClientTransport clears it before each one.
// The fallback provider reads it when building the NTLM AUTHENTICATE message
// so the channel binding token (CBT) can be included.
type certCapture struct {
	mu   sync.RWMutex
	cert *x509.Certificate
}

func (c *certCapture) store(cert *x509.Certificate) {
	c.mu.Lock()
	c.cert = cert
	c.mu.Unlock()
}

func (c *certCapture) load() *x509.Certificate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cert
}

// certCapturingTransport wraps a base RoundTripper and records the TLS server
// certificate from every HTTPS response. It is transparent to the caller.
type certCapturingTransport struct {
	base    http.RoundTripper
	capture *certCapture
}

func (t *certCapturingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		t.capture.store(resp.TLS.PeerCertificates[0])
	}
	return resp, nil
}

// ntlmCBTContext is an NTLM client security context that includes a channel
// binding token (CBT) in the AUTHENTICATE message. It calls the raw
// sspi.Context.Update directly so it can supply a SECBUFFER_CHANNEL_BINDINGS
// input buffer — a feature the ntlm package's ClientContext.Update does not
// expose. This satisfies IIS Extended Protection for Authentication (EPA).
type ntlmCBTContext struct {
	sctxt *sspi.Context
	cbt   []byte
}

// newNTLMCBTContext creates an NTLM client context and returns the initial
// NEGOTIATE token. cbt is the pre-computed GSS channel bindings blob; pass
// nil for plain-HTTP endpoints where there is no TLS session to bind to.
func newNTLMCBTContext(creds *sspi.Credentials, cbt []byte) (*ntlmCBTContext, []byte, error) {
	buf := make([]byte, ntlm.PackageInfo.MaxToken)
	c := sspi.NewClientContext(creds, sspi.ISC_REQ_CONNECTION)

	var outBuf [1]sspi.SecBuffer
	outBuf[0].Set(sspi.SECBUFFER_TOKEN, buf)
	outBufs := &sspi.SecBufferDesc{
		Version:      sspi.SECBUFFER_VERSION,
		BuffersCount: 1,
		Buffers:      &outBuf[0],
	}
	var inBuf [1]sspi.SecBuffer
	inBuf[0].Set(sspi.SECBUFFER_TOKEN, nil)
	inBufs := &sspi.SecBufferDesc{
		Version:      sspi.SECBUFFER_VERSION,
		BuffersCount: 1,
		Buffers:      &inBuf[0],
	}

	ret := c.Update(nil, outBufs, inBufs)
	switch ret {
	case sspi.SEC_I_CONTINUE_NEEDED:
		// expected: NTLM requires a second round-trip for the challenge
	case sspi.SEC_I_COMPLETE_NEEDED, sspi.SEC_I_COMPLETE_AND_CONTINUE:
		if r := sspi.CompleteAuthToken(c.Handle, outBufs); r != sspi.SEC_E_OK {
			c.Release()
			return nil, nil, r
		}
	default:
		c.Release()
		return nil, nil, fmt.Errorf("NTLM negotiate failed: %w", ret)
	}
	token, err := sspiToken(buf, outBuf[0].BufferSize)
	if err == nil && len(token) == 0 {
		err = errors.New("NTLM negotiate produced no token")
	}
	if err != nil {
		c.Release()
		return nil, nil, err
	}
	return &ntlmCBTContext{sctxt: c, cbt: cbt}, token, nil
}

// Update processes the server NTLM challenge and produces the AUTHENTICATE
// token. When a CBT was set on creation, it is supplied as a second
// SECBUFFER_CHANNEL_BINDINGS input buffer so that IIS EPA validation passes.
func (c *ntlmCBTContext) Update(challenge []byte) (bool, []byte, error) {
	buf := make([]byte, ntlm.PackageInfo.MaxToken)

	var inBuf [2]sspi.SecBuffer
	inBuf[0].Set(sspi.SECBUFFER_TOKEN, challenge)
	inBufs := &sspi.SecBufferDesc{
		Version:      sspi.SECBUFFER_VERSION,
		BuffersCount: 1,
		Buffers:      &inBuf[0],
	}
	if len(c.cbt) > 0 {
		inBuf[1].Set(sspi.SECBUFFER_CHANNEL_BINDINGS, c.cbt)
		inBufs.BuffersCount = 2
	}

	var outBuf [1]sspi.SecBuffer
	outBuf[0].Set(sspi.SECBUFFER_TOKEN, buf)
	outBufs := &sspi.SecBufferDesc{
		Version:      sspi.SECBUFFER_VERSION,
		BuffersCount: 1,
		Buffers:      &outBuf[0],
	}

	var done bool
	switch ret := c.sctxt.Update(nil, outBufs, inBufs); ret {
	case sspi.SEC_E_OK:
		done = true
	case sspi.SEC_I_CONTINUE_NEEDED:
	case sspi.SEC_I_COMPLETE_NEEDED, sspi.SEC_I_COMPLETE_AND_CONTINUE:
		if r := sspi.CompleteAuthToken(c.sctxt.Handle, outBufs); r != sspi.SEC_E_OK {
			return false, nil, r
		}
		done = ret == sspi.SEC_I_COMPLETE_NEEDED
	default:
		return false, nil, fmt.Errorf("NTLM authenticate failed: %w", ret)
	}
	token, err := sspiToken(buf, outBuf[0].BufferSize)
	if err != nil {
		return false, nil, err
	}
	return done, token, nil
}

func (c *ntlmCBTContext) Release() error {
	return c.sctxt.Release()
}

// ntlmWithCBTProvider creates NTLM contexts that include a channel binding
// token derived from the TLS certificate captured by certCapturingTransport.
// Tokens are sent under the Negotiate scheme: IIS's AcceptSecurityContext
// recognises the NTLMSSP signature regardless of which HTTP scheme header
// carries them.
type ntlmWithCBTProvider struct {
	creds   *sspi.Credentials
	capture *certCapture
}

func (p *ntlmWithCBTProvider) NewContext() (clientSecurityContext, []byte, error) {
	var cbt []byte
	if cert := p.capture.load(); cert != nil {
		var err error
		cbt, err = createChannelBindings(cert)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create channel bindings for NTLM fallback: %w", err)
		}
		debugf("fallback: computed CBT from TLS cert (%d bytes raw cert → %d bytes CBT)", len(cert.Raw), len(cbt))
	} else {
		debugf("fallback: no TLS cert captured — NTLM will proceed without CBT (plain HTTP or cert not yet seen)")
	}
	return newNTLMCBTContext(p.creds, cbt)
}

func (p *ntlmWithCBTProvider) Scheme() string { return negotiate }

// --- Transport ---

// ClientTransport is an http.RoundTripper that authenticates each outbound
// request using the calling process's own Windows credentials via Kerberos
// (SPNEGO). When a fallback provider is configured it retries with NTLM
// if the server returns a bare 401.
type ClientTransport struct {
	base             http.RoundTripper
	creds            *sspi.Credentials
	fallbackCreds    *sspi.Credentials // non-nil when a fallback provider is configured
	provider         clientSecurityProvider
	fallbackProvider clientSecurityProvider
	target           string // SPN for errors
	verifyMutual     bool
	serialize        bool
	mu               sync.Mutex

	// bindConn says base reports, through httptrace, the connection each
	// request goes out on before the request is written. The first token of
	// a channelBoundProvider is then built for that connection and carries
	// its server certificate as the channel binding. It is set only when
	// base is an *http.Transport: another RoundTripper may not report its
	// connection, or may send a copy of the request the token never reaches.
	bindConn bool

	// capture, when set, receives the server certificate seen by base, and
	// plainBase is base without that recording. Requests that are not
	// authenticated go through plainBase, so only the request being
	// authenticated - one at a time, under mu - ever writes to capture.
	capture   *certCapture
	plainBase http.RoundTripper

	// allowedHosts holds the lower-cased hostnames credentials may be sent to.
	// nil means no restriction at all; NewNegotiateTransport always sets it,
	// so that only happens when the struct is built directly, as tests do.
	allowedHosts map[string]bool
	// allowHTTP permits authenticating over plain http://.
	allowHTTP bool
}

// ClientConfig configures NewNegotiateTransport.
type ClientConfig struct {
	// NTLMFallback enables NTLM-within-SPNEGO when the server answers the
	// Kerberos attempt with a bare 401.
	NTLMFallback bool
	// Base sends the requests. nil means http.DefaultTransport.
	Base http.RoundTripper
	// AllowedHosts are the hostnames (without port) credentials may be sent
	// to, compared case-insensitively. Empty means the host part of the SPN.
	AllowedHosts []string
	// AllowInsecureHTTP permits authenticating over plain http://.
	AllowInsecureHTTP bool
}

// spnHost returns the lower-cased host component of an SPN such as
// "HTTP/api.example.local", "HTTP/api.example.local:8443" or
// "HTTP/api.example.local/service", or "" when the SPN has none.
func spnHost(spn string) string {
	parts := strings.Split(spn, "/")
	if len(parts) < 2 {
		return ""
	}
	host := parts[1]
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	return canonicalHost(host)
}

// canonicalHost lower-cases a hostname and drops surrounding space and the
// trailing dot of a fully-qualified name, so equivalent spellings compare equal.
func canonicalHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// mayAuthenticate reports whether credentials may be sent to u: the scheme
// must be https (or http when explicitly allowed) and the host must be one the
// transport was set up for.
func (t *ClientTransport) mayAuthenticate(u *url.URL) bool {
	if t.allowedHosts == nil {
		return true
	}
	if u == nil {
		return false
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && t.allowHTTP) {
		return false
	}
	return t.allowedHosts[canonicalHost(u.Hostname())]
}

// NewNegotiateTransport acquires the current process's credentials and returns
// a transport that authenticates to spn with Kerberos (SPNEGO). When
// ntlmFallback is true, a bare 401 from the server triggers a second attempt
// using NTLM tokens sent under the Negotiate scheme — IIS's SSPI layer
// recognises the NTLMSSP signature regardless of the HTTP scheme header.
//
// Over https both attempts carry the server's TLS certificate as a channel
// binding token, which a server enforcing Extended Protection for
// Authentication (EPA) requires. The Kerberos token is bound to the
// certificate of the very connection it is sent on, which takes a base
// transport that is an *http.Transport (the default); with any other
// RoundTripper it goes out unbound. The NTLM fallback binds to the certificate
// seen on the Kerberos attempt's response.
//
// Credentials are only ever sent over https to cfg.AllowedHosts, which defaults
// to the host named in spn. Any other request - a redirect to a different
// host, say - is handed to the base transport untouched, with no credentials.
// An SPN with no host component needs cfg.AllowedHosts spelled out.
func NewNegotiateTransport(spn string, cfg ClientConfig) (*ClientTransport, error) {
	if spn == "" {
		return nil, fmt.Errorf("gwim: Negotiate SPN is required")
	}
	// Resolved before any credentials are acquired, so this error path has
	// nothing to release.
	allowedHosts := make(map[string]bool)
	for _, h := range cfg.AllowedHosts {
		if h = canonicalHost(h); h != "" {
			allowedHosts[h] = true
		}
	}
	if len(allowedHosts) == 0 {
		h := spnHost(spn)
		if h == "" {
			return nil, fmt.Errorf("gwim: cannot derive a host from SPN %q; name the hosts that may receive credentials with WithClientAllowedHosts", spn)
		}
		allowedHosts[h] = true
	}
	// Credentials never go to an unrestricted set of hosts: a nil or empty
	// allow-list here would let any redirect target receive them.
	contract.Invariant(len(allowedHosts) > 0, "outbound credentials would be sent to any host")
	ntlmFallback, base := cfg.NTLMFallback, cfg.Base
	creds, err := spnego.AcquireCurrentUserCredentials()
	if err != nil {
		return nil, fmt.Errorf("failed to acquire credentials for outbound Negotiate: %w", err)
	}
	if base == nil {
		base = http.DefaultTransport
	}
	_, bindConn := base.(*http.Transport)
	ct := &ClientTransport{
		base:         base,
		creds:        creds,
		provider:     &spnegoProvider{creds: creds, spn: spn},
		target:       spn,
		verifyMutual: true,
		bindConn:     bindConn,
		allowedHosts: allowedHosts,
		allowHTTP:    cfg.AllowInsecureHTTP,
	}
	if ntlmFallback {
		ntlmCreds, err := ntlm.AcquireCurrentUserCredentials()
		if err != nil {
			_ = creds.Release()
			return nil, fmt.Errorf("failed to acquire NTLM credentials for fallback: %w", err)
		}
		// Wrap the base transport to capture the TLS server certificate.
		// certCapturingTransport records the cert from the Kerberos attempt's response;
		// ntlmWithCBTProvider reads it when creating the AUTHENTICATE message.
		capture := &certCapture{}
		ct.plainBase = ct.base
		ct.capture = capture
		ct.base = &certCapturingTransport{base: ct.base, capture: capture}
		ct.fallbackCreds = ntlmCreds
		ct.fallbackProvider = &ntlmWithCBTProvider{creds: ntlmCreds, capture: capture}
		// Requests are serialised because NTLM binds its handshake state to
		// the underlying TCP connection.
		ct.serialize = true
	}
	ct.checkInvariant()
	return ct, nil
}

// checkInvariant checks what every transport NewNegotiateTransport builds
// keeps for its whole life.
func (t *ClientTransport) checkInvariant() {
	contract.Invariant(t.base != nil && t.provider != nil && t.creds != nil, "transport is missing its base, provider or credentials")
	contract.Invariant(len(t.allowedHosts) > 0, "transport has no host allow-list")
	// The fallback, the certificate it binds to, the transport that does not
	// record certificates, and the serialisation that keeps one handshake at
	// a time on capture all come together or not at all.
	fallback := t.fallbackProvider != nil
	contract.Invariant(fallback == (t.fallbackCreds != nil) && fallback == (t.capture != nil) &&
		fallback == (t.plainBase != nil) && fallback == t.serialize,
		"transport fallback state is only partly configured")
}

// Close releases the Windows SSPI credentials held by the transport.
// Call this on shutdown, after the last request has completed.
func (t *ClientTransport) Close() error {
	var err error
	if t.creds != nil {
		err = t.creds.Release()
	}
	if t.fallbackCreds != nil {
		if err2 := t.fallbackCreds.Release(); err == nil {
			err = err2
		}
	}
	return err
}

// RoundTrip performs the handshake and returns the response to the
// authenticated request. A bare 401 triggers the fallback provider when one
// is configured; otherwise it is returned to the caller as-is.
//
// A request to a host or scheme the transport may not authenticate to is sent
// through the base transport as it stands, with no handshake and no
// credentials - the same thing http.Client does with the Authorization header
// on a cross-host redirect.
func (t *ClientTransport) RoundTrip(req *http.Request) (resp *http.Response, err error) {
	if req == nil || req.URL == nil {
		closeBody(req)
		return nil, errors.New("gwim: RoundTrip needs a request with a URL")
	}
	// RoundTrip runs on the caller's goroutine, so a contract violation
	// below would take the caller down with it. Report it as the error of
	// this request instead.
	defer func() {
		if v := contract.AsViolation(recover()); v != nil {
			if resp != nil {
				drainAndClose(resp)
			}
			resp, err = nil, v
		}
	}()
	if !t.mayAuthenticate(req.URL) {
		debugf("not authenticating request to %q: outside the allowed hosts or scheme for %q", req.URL, t.target)
		if t.plainBase != nil {
			return t.plainBase.RoundTrip(req)
		}
		return t.base.RoundTrip(req)
	}

	if t.serialize {
		t.mu.Lock()
		defer t.mu.Unlock()
	}
	// Forget the certificate of any earlier request: the fallback must bind
	// to the certificate this request's own connection presented, or to none.
	if t.capture != nil {
		t.capture.store(nil)
	}

	debugf("primary: starting %s handshake for %q", t.provider.Scheme(), t.target)
	resp, err = t.runHandshake(req, t.provider, t.verifyMutual, false)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusUnauthorized && t.fallbackProvider != nil {
		debugf("primary: bare 401 — triggering %s fallback", t.fallbackProvider.Scheme())
		drainAndClose(resp)
		return t.runHandshake(req, t.fallbackProvider, false, true)
	}
	return resp, nil
}

// runHandshake drives the multi-leg token exchange for a single provider.
// bodyConsumed signals that the original request body has already been sent
// on a previous attempt and must be replayed via GetBody from the first leg.
func (t *ClientTransport) runHandshake(req *http.Request, provider clientSecurityProvider, verifyMutual, bodyConsumed bool) (*http.Response, error) {
	contract.Require(provider != nil, "runHandshake needs a provider")
	resp, err := t.handshake(req, provider, verifyMutual, bodyConsumed)
	// The RoundTripper contract: exactly one of a response and an error.
	contract.Ensure((resp == nil) != (err == nil), "handshake returned both or neither of a response and an error")
	return resp, err
}

// handshake is the unchecked body of runHandshake.
func (t *ClientTransport) handshake(req *http.Request, provider clientSecurityProvider, verifyMutual, bodyConsumed bool) (*http.Response, error) {
	scheme := provider.Scheme()
	var (
		secCtx clientSecurityContext
		token  []byte
		resp   *http.Response // the answer to a leg that has already been sent
		err    error
	)
	if bp, ok := provider.(channelBoundProvider); ok && t.bindConn {
		if secCtx, resp, err = t.sendBoundFirstLeg(req, provider, bp, bodyConsumed); err != nil {
			return nil, err
		}
	} else {
		if secCtx, token, err = provider.NewContext(); err == nil && len(token) == 0 {
			// Without a token the first leg would go out with no
			// Authorization header at all: unauthenticated, not failed.
			_ = secCtx.Release()
			err = errors.New("the security context produced no initial token")
		}
		if err != nil {
			closeBody(req)
			return nil, fmt.Errorf("failed to start %s context for %q: %w", scheme, t.target, err)
		}
		debugf("handshake(%s): initial token %s", scheme, tokenKind(token))
	}
	contract.Invariant(secCtx != nil, "handshake started without a security context")
	defer secCtx.Release() //nolint:errcheck

	for leg := 0; leg < maxClientAuthLegs; leg++ {
		if resp == nil {
			contract.Invariant(len(token) > 0, "handshake leg about to be sent without a token")
			attempt, err := clientAuthAttempt(req, scheme, token, leg, bodyConsumed)
			if err != nil {
				closeBody(req)
				return nil, err
			}

			debugf("handshake(%s): leg %d → sending %s token", scheme, leg, tokenKind(token))
			if resp, err = t.base.RoundTrip(attempt); err != nil {
				return nil, err
			}
		}
		debugf("handshake(%s): leg %d ← %s  WWW-Authenticate: %q", scheme, leg, resp.Status, resp.Header.Get(wwwAuthenticate))

		serverToken, err := clientAuthChallenge(resp, scheme)
		if err != nil {
			drainAndClose(resp)
			return nil, err
		}
		debugf("handshake(%s): leg %d server token %s", scheme, leg, tokenKind(serverToken))

		if resp.StatusCode != http.StatusUnauthorized {
			// The exchange is over. When SPNEGO includes a mutual
			// authentication token, feeding it to the context proves the
			// server holds the SPN's key - but only if the context then
			// reports itself complete. An error, or a step that leaves the
			// context still wanting another round, means the response cannot
			// be trusted and must not reach the caller. A response that
			// carries no token is accepted as it is, so the server's identity
			// then rests on TLS certificate validation alone.
			if verifyMutual && len(serverToken) > 0 {
				done, _, err := secCtx.Update(serverToken)
				if err == nil && !done {
					err = errors.New("the server's final token did not complete the security context")
				}
				if err != nil {
					drainAndClose(resp)
					return nil, fmt.Errorf("mutual authentication with %q failed: %w", t.target, err)
				}
			}
			return resp, nil
		}

		if len(serverToken) == 0 {
			// Rejected without a continuation token: there is nothing left to
			// negotiate, so hand the 401 back for the caller (or fallback) to handle.
			return resp, nil
		}

		// Draining rather than abandoning the body returns the connection to
		// the pool, which is what lets the next leg reuse it.
		drainAndClose(resp)
		_, next, err := secCtx.Update(serverToken)
		if err != nil {
			closeBody(req)
			return nil, fmt.Errorf("%s handshake with %q failed: %w", scheme, t.target, err)
		}
		if len(next) == 0 {
			closeBody(req)
			return nil, fmt.Errorf("%s handshake with %q stalled: the server challenged again but the context produced no token", scheme, t.target)
		}
		token = next
		resp = nil
		bodyConsumed = true
	}

	closeBody(req)
	return nil, fmt.Errorf("%s handshake with %q did not complete within %d legs", scheme, t.target, maxClientAuthLegs)
}

// sendBoundFirstLeg sends the first leg of a handshake with its token bound
// to the TLS connection that carries it. A token can only be bound to a
// connection that already exists, and the base transport picks the connection
// after it has been handed the request - so the token is built in the
// transport's GotConn hook, which runs once the connection is chosen and
// before the request is written to it. Binding to a certificate seen any
// earlier would not do: the request could travel on a different connection,
// and a token bound to one server's certificate but delivered to another
// party is exactly what that party needs to relay it.
//
// A connection with no server certificate (plain http) gets an unbound token.
//
// The request starts out carrying an unbound token, which the hook replaces.
// A base transport that never reports its connection - one whose TLSNextProto
// speaks some other protocol, say - therefore still sends the request exactly
// once, authenticated as it was before channel binding existed, instead of
// sending it bare and again after the 401.
//
// When the hook cannot build a token it stops the request before any of it is
// written: it cancels the request's context, which HTTP/2 checks before writing
// the headers, and on HTTP/1 it closes the connection the transport is about to
// write to. A request that fails here was never delivered, so the caller can
// safely retry it.
func (t *ClientTransport) sendBoundFirstLeg(req *http.Request, provider clientSecurityProvider, bp channelBoundProvider, bodyConsumed bool) (clientSecurityContext, *http.Response, error) {
	scheme := provider.Scheme()
	attempt, err := clientAuthAttempt(req, scheme, nil, 0, bodyConsumed)
	if err != nil {
		closeBody(req)
		return nil, nil, err
	}

	secCtx, token, err := provider.NewContext()
	if err == nil && len(token) == 0 {
		_ = secCtx.Release()
		err = errors.New("the security context produced no initial token")
	}
	if err != nil {
		closeBody(req)
		return nil, nil, fmt.Errorf("failed to start %s context for %q: %w", scheme, t.target, err)
	}
	header := attempt.Header
	header.Set(authorization, scheme+" "+base64.StdEncoding.EncodeToString(token))

	ctx, cancel := context.WithCancel(attempt.Context())
	var (
		ctxErr error
		bound  bool
	)
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		// The transport comes here again when it retries on a fresh
		// connection after a reused one turned out to be dead. A token
		// belongs to one connection, so each gets a new one.
		if secCtx != nil {
			_ = secCtx.Release()
		}
		secCtx, ctxErr, bound = nil, nil, true
		header.Del(authorization)

		fail := func(err error) {
			ctxErr = err
			cancel()
			if !isHTTP2Conn(info.Conn) {
				// HTTP/1 writes the request without looking at the context
				// again, so take away the connection it would write to.
				// An HTTP/2 connection carries other requests' streams and
				// is left alone: the cancellation stops this one.
				_ = info.Conn.Close()
			}
		}
		var cbt []byte
		if leaf := connLeaf(info.Conn); leaf != nil {
			var err error
			if cbt, err = createChannelBindings(leaf); err != nil {
				fail(err)
				return
			}
		}
		debugf("handshake(%s): binding first token to its connection (%d bytes of channel bindings)", scheme, len(cbt))
		c, token, err := bp.NewBoundContext(cbt)
		if err == nil && len(token) == 0 {
			_ = c.Release()
			err = errors.New("the bound security context produced no initial token")
		}
		if err != nil {
			fail(err)
			return
		}
		secCtx = c
		header.Set(authorization, scheme+" "+base64.StdEncoding.EncodeToString(token))
	}}

	resp, err := t.base.RoundTrip(attempt.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if ctxErr != nil {
		cancel()
		if err == nil {
			drainAndClose(resp)
		}
		return nil, nil, fmt.Errorf("failed to start %s context for %q: %w", scheme, t.target, ctxErr)
	}
	if err != nil {
		cancel()
		if secCtx != nil {
			_ = secCtx.Release()
		}
		return nil, nil, err
	}
	if !bound {
		debugf("handshake(%s): base transport reported no connection - the first token went out unbound", scheme)
	}
	contract.Ensure(secCtx != nil, "first leg answered without a security context to continue it")
	// The response body is read under ctx; release it once the body is done.
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return secCtx, resp, nil
}

// isHTTP2Conn reports whether c is a TLS connection that negotiated HTTP/2.
func isHTTP2Conn(c net.Conn) bool {
	tc, ok := c.(interface{ ConnectionState() tls.ConnectionState })
	return ok && tc.ConnectionState().NegotiatedProtocol == "h2"
}

// cancelOnClose releases a request context once the response body read under
// it has been closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// clientAuthAttempt clones req with the Authorization header set to token; a
// nil token leaves the header for the caller to set. Continuation legs and
// fallback attempts re-read the body via GetBody, since a previous send has
// already consumed it.
func clientAuthAttempt(req *http.Request, scheme string, token []byte, leg int, bodyConsumed bool) (*http.Request, error) {
	attempt := req.Clone(req.Context())
	if req.Body != nil && (leg > 0 || bodyConsumed) {
		if req.GetBody == nil {
			return nil, fmt.Errorf("gwim: %s continuation requires a replayable request body - build the request with http.NewRequest and a *bytes.Reader, *bytes.Buffer or *strings.Reader", scheme)
		}
		body, err := req.GetBody()
		if err != nil {
			return nil, fmt.Errorf("failed to replay request body for %s continuation: %w", scheme, err)
		}
		attempt.Body = body
	}
	if token != nil {
		attempt.Header.Set(authorization, scheme+" "+base64.StdEncoding.EncodeToString(token))
	}
	return attempt, nil
}

// clientAuthChallenge returns the decoded token from a challenge for scheme,
// or nil when the response carries no token for it.
func clientAuthChallenge(resp *http.Response, scheme string) ([]byte, error) {
	prefix := scheme + " "
	for _, header := range resp.Header.Values(wwwAuthenticate) {
		header = strings.TrimSpace(header)
		if header == scheme {
			return nil, nil
		}
		if !strings.HasPrefix(header, prefix) {
			continue
		}
		token, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
		if err != nil {
			return nil, fmt.Errorf("invalid %s token in %s header: %w", scheme, wwwAuthenticate, err)
		}
		return token, nil
	}
	return nil, nil
}

func drainAndClose(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, drainLimit))
	_ = resp.Body.Close()
}

// closeBody satisfies the RoundTripper contract, which requires the request
// body to be closed on every path that does not hand it to the base transport.
func closeBody(req *http.Request) {
	if req != nil && req.Body != nil {
		_ = req.Body.Close()
	}
}
