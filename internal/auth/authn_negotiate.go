// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/akennis/gwim/internal/contract"
	"github.com/alexbrainman/sspi"
	spnego "github.com/alexbrainman/sspi/negotiate"
	"github.com/patrickmn/go-cache"
)

// ntlmScheme is the HTTP authentication scheme that carries raw NTLM
// messages. The middleware only speaks it when it accepts NTLM.
const (
	ntlmScheme = "NTLM"
	ntlmSpc    = ntlmScheme + " "
)

// The security packages Negotiate can settle on that the middleware knows.
const (
	kerberosPackage = "Kerberos"
	ntlmPackage     = "NTLM"
)

// ntlmSignature opens every raw NTLM message.
var ntlmSignature = []byte("NTLMSSP\x00")

// AcceptedPackages selects the security packages the authentication
// middleware accepts. Its zero value, KerberosOnly, accepts Kerberos alone.
type AcceptedPackages int

const (
	// KerberosOnly accepts Kerberos and nothing else. The NTLM scheme is
	// neither offered nor accepted, a raw NTLM token is refused before SSPI
	// sees it, and a Negotiate handshake that settles on NTLM - or on any
	// package but Kerberos - is refused once it completes.
	KerberosOnly AcceptedPackages = iota
	// KerberosOrNTLM accepts Kerberos or NTLM, under the Negotiate scheme
	// or, for NTLM, the NTLM scheme too.
	KerberosOrNTLM
)

func (a AcceptedPackages) valid() bool { return a == KerberosOnly || a == KerberosOrNTLM }

// allowsNTLM reports whether a accepts NTLM.
func (a AcceptedPackages) allowsNTLM() bool { return a == KerberosOrNTLM }

// accepts reports whether a handshake that completed with pkg may
// authenticate the client.
func (a AcceptedPackages) accepts(pkg string) bool {
	switch {
	case strings.EqualFold(pkg, kerberosPackage):
		return true
	case strings.EqualFold(pkg, ntlmPackage):
		return a.allowsNTLM()
	}
	return false
}

// String names the packages a accepts, for refusal messages.
func (a AcceptedPackages) String() string {
	if a.allowsNTLM() {
		return kerberosPackage + " or " + ntlmPackage
	}
	return kerberosPackage
}

type serverContext interface {
	// Update hands SSPI one client token, with the channel bindings cbt when
	// binding is on, and returns whether the context is complete and the
	// token to send back: a continuation challenge, or on completion the
	// mutual-authentication reply, if any.
	Update(clientToken, cbt []byte) (done bool, out []byte, err error)
	GetUsername() (string, error)
	// PackageName names the security package the context settled on.
	PackageName() (string, error)
	Release() error
}

// contextProvider starts a server context. flags are the
// AcceptSecurityContext requirements.
type contextProvider interface {
	NewServerContext(creds *sspi.Credentials, flags uint32) serverContext
}

type defaultContextProvider struct{}

func (p *defaultContextProvider) NewServerContext(creds *sspi.Credentials, flags uint32) serverContext {
	return &sspiServerContext{c: sspi.NewServerContext(creds, flags)}
}

// sspiServerContext is a server context accepted directly through SSPI, so
// that a token can carry channel bindings and a handshake can run over more
// than one leg. With Negotiate credentials it accepts SPNEGO tokens and raw
// NTLM messages alike.
type sspiServerContext struct {
	c *sspi.Context
}

func (k *sspiServerContext) Update(clientToken, cbt []byte) (bool, []byte, error) {
	pkg, err := spnego.GetPackageInfo()
	if err != nil {
		return false, nil, err
	}
	out := make([]byte, pkg.MaxToken)
	var outBuf [1]sspi.SecBuffer
	outBuf[0].Set(sspi.SECBUFFER_TOKEN, out)
	outDesc := &sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: 1, Buffers: &outBuf[0]}

	var done bool
	switch ret := k.c.Update(nil, outDesc, tokenInput(clientToken, cbt)); ret {
	case sspi.SEC_E_OK:
		done = true
	case sspi.SEC_I_CONTINUE_NEEDED:
	case sspi.SEC_I_COMPLETE_NEEDED, sspi.SEC_I_COMPLETE_AND_CONTINUE:
		if r := sspi.CompleteAuthToken(k.c.Handle, outDesc); r != sspi.SEC_E_OK {
			return false, nil, r
		}
		done = ret == sspi.SEC_I_COMPLETE_NEEDED
	default:
		return false, nil, ret
	}
	token, err := sspiToken(out, outBuf[0].BufferSize)
	if err != nil {
		return false, nil, err
	}
	return done, token, nil
}

func (k *sspiServerContext) Release() error { return k.c.Release() }

// The SSPI context attributes the middleware reads: SECPKG_ATTR_NAMES,
// SECPKG_ATTR_PACKAGE_INFO, SECPKG_ATTR_NEGOTIATION_INFO and
// SECPKG_ATTR_NATIVE_NAMES.
const (
	secpkgAttrNames           = 1
	secpkgAttrPackageInfo     = 10
	secpkgAttrNegotiationInfo = 12
	secpkgAttrNativeNames     = 13
)

// secEUnsupportedFunction is SEC_E_UNSUPPORTED_FUNCTION, which the sspi
// library does not name.
const secEUnsupportedFunction = syscall.Errno(0x80090302)

// GetUsername mirrors kerberos.ServerContext.GetUsername in the sspi library,
// so a Kerberos name has the "user@REALM" form. An NTLM context - and any
// package that does not answer SECPKG_ATTR_NATIVE_NAMES - is asked for
// SECPKG_ATTR_NAMES ("DOMAIN\user") instead.
func (k *sspiServerContext) GetUsername() (string, error) {
	if pkg, err := k.PackageName(); err == nil && strings.EqualFold(pkg, ntlmPackage) {
		return getSSPIUsername(k.c.Handle)
	}
	var ns struct {
		ClientName *uint16
		ServerName *uint16
	}
	ret := sspi.QueryContextAttributes(k.c.Handle, secpkgAttrNativeNames, (*byte)(unsafe.Pointer(&ns)))
	if ret == secEUnsupportedFunction {
		return getSSPIUsername(k.c.Handle)
	}
	if ret != sspi.SEC_E_OK {
		return "", ret
	}
	if ns.ServerName != nil {
		sspi.FreeContextBuffer((*byte)(unsafe.Pointer(ns.ServerName)))
	}
	if ns.ClientName == nil {
		return "", errors.New("SSPI reported success but no client name")
	}
	defer sspi.FreeContextBuffer((*byte)(unsafe.Pointer(ns.ClientName)))
	return syscall.UTF16ToString((*[2 << 20]uint16)(unsafe.Pointer(ns.ClientName))[:]), nil
}

// PackageName reports the package a completed Negotiate context settled on,
// falling back to SECPKG_ATTR_PACKAGE_INFO for a context that does not
// answer SECPKG_ATTR_NEGOTIATION_INFO.
func (k *sspiServerContext) PackageName() (string, error) {
	var ni struct {
		PackageInfo      *sspi.SecPkgInfo
		NegotiationState uint32
	}
	ret := sspi.QueryContextAttributes(k.c.Handle, secpkgAttrNegotiationInfo, (*byte)(unsafe.Pointer(&ni)))
	if ret != sspi.SEC_E_OK {
		ret = sspi.QueryContextAttributes(k.c.Handle, secpkgAttrPackageInfo, (*byte)(unsafe.Pointer(&ni.PackageInfo)))
		if ret != sspi.SEC_E_OK {
			return "", ret
		}
	}
	if ni.PackageInfo == nil {
		return "", errors.New("SSPI reported no security package")
	}
	defer sspi.FreeContextBuffer((*byte)(unsafe.Pointer(ni.PackageInfo)))
	if ni.PackageInfo.Name == nil {
		return "", errors.New("SSPI reported a security package with no name")
	}
	return syscall.UTF16ToString((*[1 << 10]uint16)(unsafe.Pointer(ni.PackageInfo.Name))[:]), nil
}

// SecPkgContext_Names is SecPkgContext_NamesW, the SECPKG_ATTR_NAMES answer.
type SecPkgContext_Names struct {
	UserName *uint16
}

// getSSPIUsername reads SECPKG_ATTR_NAMES, the "DOMAIN\user" form.
func getSSPIUsername(sctxt *sspi.CtxtHandle) (string, error) {
	var n SecPkgContext_Names
	ret := sspi.QueryContextAttributes(sctxt, secpkgAttrNames, (*byte)(unsafe.Pointer(&n)))
	if ret != sspi.SEC_E_OK {
		return "", ret
	}
	if n.UserName == nil {
		return "", errors.New("SSPI reported success but no user name")
	}
	defer sspi.FreeContextBuffer((*byte)(unsafe.Pointer(n.UserName)))
	return syscall.UTF16ToString((*[2 << 20]uint16)(unsafe.Pointer(n.UserName))[:]), nil
}

// handshakeSession owns one in-progress server context between the legs of
// a multi-leg handshake. mu serialises every use of the context, and
// released makes release idempotent: the handler, and the cache's eviction
// callback that the handler's own cache deletes trigger, may each ask for
// it. scheme is the HTTP scheme the handshake began under; every leg must
// use it.
type handshakeSession struct {
	mu       sync.Mutex
	ctx      serverContext
	scheme   string
	released bool
}

// release frees the underlying SSPI context exactly once.
func (s *handshakeSession) release() {
	contract.Require(s != nil && s.ctx != nil, "release of a session that never had a context")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.released {
		s.released = true
		_ = s.ctx.Release()
	}
}

// ended reports whether the session's context has been released.
func (s *handshakeSession) ended() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.released
}

// NegotiateAuthn returns the authentication middleware, accepting the
// security packages accepted names: Kerberos alone, unless told otherwise.
func NegotiateAuthn(serverCreds *sspi.Credentials, accepted AcceptedPackages, opts AuthErrorHandlers, srvOpts ServerAuthOptions) func(http.Handler) http.Handler {
	opts.ApplyGeneralError()
	return negotiateAuthn(serverCreds, &defaultContextProvider{}, cache.New(1*time.Minute, 2*time.Minute), accepted, opts, srvOpts)
}

// negotiateAuthn accepts Negotiate (SPNEGO) tokens and, when accepted allows
// NTLM, raw NTLM tokens under the NTLM scheme too. A handshake that SSPI
// completes in one leg - the usual Kerberos case - needs nothing more. One
// that SSPI leaves incomplete - every NTLM login - gets its continuation
// token back in a 401 challenge under the scheme the client used, and the
// context is kept, keyed by connection ID, for the client's next token on
// the same connection. That needs HTTP/1.x; over HTTP/2 a multi-leg
// handshake is refused. Every request must arrive on a server prepared by
// ConfigureServer, which assigns the connection IDs; any other request is
// refused through OnServerNotConfigured.
//
// A completed handshake authenticates the client only if accepted accepts
// the package it used; anything else is refused.
func negotiateAuthn(serverCreds *sspi.Credentials, cp contextProvider, sessions *cache.Cache, accepted AcceptedPackages, errHndlrs AuthErrorHandlers, srvOpts ServerAuthOptions) func(http.Handler) http.Handler {
	contract.Requiref(accepted.valid(), "unknown accepted packages %d", int(accepted))
	// The eviction callback it installs releases each session evicted.
	pending := newPendingHandshakes(sessions, srvOpts)

	// challenge asks an unauthenticated client for a token under every
	// scheme the middleware accepts, Negotiate first.
	challenge := func(w http.ResponseWriter) {
		w.Header().Set(wwwAuthenticate, negotiate)
		if accepted.allowsNTLM() {
			w.Header().Add(wwwAuthenticate, ntlmScheme)
		}
	}

	// authenticate is the middleware's work on one request: it returns the
	// request to hand on, carrying the identity, or nil when it has answered
	// the request itself.
	authenticate := func(w http.ResponseWriter, r *http.Request) *http.Request {
		// Before anything else, even a restored identity: a request that
		// did not come over TLS is refused without a challenge, so no
		// client is ever asked to send its token in the clear.
		if !requireTLS(w, r, errHndlrs) {
			return nil
		}
		// Next, a server that ConfigureServer did not prepare is refused on
		// every request, so the mistake shows on the first one rather than
		// only for the occasional client that needs a second leg.
		connID, ok := requireServerConnection(w, r, errHndlrs, srvOpts.ChannelBinding)
		if !ok {
			return nil
		}

		// A restored identity skips authentication only when it is whole:
		// a username without the domain it came from cannot be told apart
		// from a same-named account of another domain, so it is
		// authenticated again.
		if hasRestoredIdentity(r) {
			return r
		}

		authHeader := r.Header.Get(authorization)
		var scheme, token64 string
		switch {
		case strings.HasPrefix(authHeader, negotiateSpc):
			scheme, token64 = negotiate, authHeader[len(negotiateSpc):]
		case accepted.allowsNTLM() && strings.HasPrefix(authHeader, ntlmSpc):
			scheme, token64 = ntlmScheme, authHeader[len(ntlmSpc):]
		}
		if scheme == "" || (scheme == ntlmScheme && token64 == "") {
			challenge(w)
			errHndlrs.GetOnUnauthorized()(w, r, fmt.Errorf("requesting client to authenticate with %s", accepted))
			return nil
		}

		clientToken, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token64))
		// A header can be non-empty yet decode to nothing: TrimSpace strips
		// Unicode spaces that net/http leaves in place. An empty token is
		// never valid, so it is refused here and never handed to SSPI.
		if err == nil && len(clientToken) == 0 {
			err = errors.New("empty authentication token")
		}
		if err != nil {
			errHndlrs.GetOnInvalidToken()(w, r, err)
			return nil
		}

		// A continuation is only ever looked up on the connection that
		// received the challenge, and only over HTTP/1.x, where a
		// connection carries one request at a time.
		contract.Invariant(connID != 0, "handshake on a connection without an ID")
		trackable := r.ProtoMajor == 1
		sessID := handshakeSessionID(connID)

		// A raw NTLM message can only ever end in NTLM. Where NTLM is not
		// accepted, refuse it now, before SSPI builds a context the client
		// need never finish. A handshake already kept for the connection is
		// dropped too, as a failed leg would drop it: left in place it
		// would hold its slot, and take the client's next token.
		if !accepted.allowsNTLM() && bytes.HasPrefix(clientToken, ntlmSignature) {
			if trackable {
				pending.dropConnection(sessID)
			}
			errHndlrs.GetOnAuthFailed()(w, r, errors.New("client offered a raw NTLM token, not Kerberos"))
			return nil
		}
		// Raw NTLM always takes two legs, which a connection that
		// multiplexes requests cannot carry. The challenge still goes out
		// over HTTP/2 - that is what makes a browser retry over HTTP/1.1 -
		// but a token under the NTLM scheme is only accepted on HTTP/1.x.
		if scheme == ntlmScheme && !trackable {
			w.Header().Add(wwwAuthenticate, ntlmScheme)
			errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("NTLM authentication requires HTTP/1.1, got %s", r.Proto))
			return nil
		}

		// Fail closed: with binding on, a request whose bindings cannot be
		// worked out is refused rather than authenticated unbound.
		cbt, err := requestChannelBindings(r, srvOpts.ChannelBinding)
		if err != nil {
			errHndlrs.GetOnAuthFailed()(w, r, err)
			return nil
		}
		acceptFlags := srvOpts.ChannelBinding.acceptFlags()
		if len(cbt) == 0 && !accepted.allowsNTLM() {
			// With binding off a Kerberos-only context asks for the
			// connection alone, as it always has: Kerberos detects replays
			// in any case. A context that may settle on NTLM - under either
			// scheme, since Negotiate can carry raw NTLM - keeps replay
			// detection.
			acceptFlags = uint32(sspi.ASC_REQ_CONNECTION)
		}

		var sess *handshakeSession
		if trackable {
			if v, found := sessions.Get(sessID); found {
				sess, _ = v.(*handshakeSession)
			}
		}
		// end drops the handshake: the cache entry, whose eviction
		// releases it, and the context itself, which may not be cached.
		end := func() {
			if trackable {
				sessions.Delete(sessID)
			}
			sess.release()
		}
		if sess != nil && sess.scheme != scheme {
			end()
			errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("handshake begun under the %s scheme continued under %s", sess.scheme, scheme))
			return nil
		}
		if sess == nil {
			sess = &handshakeSession{ctx: cp.NewServerContext(serverCreds, acceptFlags), scheme: scheme}
		}
		contract.Invariant(sess.ctx != nil, "handshake session has no server context")

		// Everything that touches the context happens under the session
		// lock, so two requests that reach the same session cannot use it
		// at once, and neither can use it after the other has finished
		// with it.
		sess.mu.Lock()
		if sess.released {
			sess.mu.Unlock()
			end()
			errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("%s handshake on this connection has already ended", scheme))
			return nil
		}
		authDone, outToken, err := sess.ctx.Update(clientToken, cbt)
		var username, pkg string
		var nameErr, pkgErr error
		if err == nil && authDone {
			pkg, pkgErr = sess.ctx.PackageName()
			username, nameErr = sess.ctx.GetUsername()
		}
		sess.mu.Unlock()

		if err != nil {
			end()
			errHndlrs.GetOnAuthFailed()(w, r, err)
			return nil
		}

		if !authDone {
			if len(outToken) == 0 {
				end()
				errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("%s handshake continues but SSPI produced no challenge", scheme))
				return nil
			}
			if !trackable {
				end()
				errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("%s handshake needs another leg, which requires HTTP/1.1", scheme))
				return nil
			}
			// Each kept handshake holds an SSPI context in LSASS, and a
			// client can leave one half finished for the price of one
			// token: cap how many are kept, and drop each when its
			// connection closes rather than only when it expires. keep
			// decides atomically whether sess is still the one kept or needs
			// a new slot.
			if err := pending.keep(r, sessID, sess); err != nil {
				end()
				errHndlrs.GetOnAuthFailed()(w, r, err)
				return nil
			}
			w.Header().Set(wwwAuthenticate, scheme+" "+base64.StdEncoding.EncodeToString(outToken))
			errHndlrs.GetOnUnauthorized()(w, r, errors.New("negotiation in progress"))
			return nil
		}

		// The context is only needed to read the identity.
		end()

		if pkgErr != nil {
			errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("cannot tell which security package authenticated the client: %w", pkgErr))
			return nil
		}
		if !accepted.accepts(pkg) {
			errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("client authenticated with %s, not %s", pkg, accepted))
			return nil
		}
		if nameErr != nil {
			errHndlrs.GetOnIdentityError()(w, r, nameErr)
			return nil
		}
		principal := username
		domain, username := SplitPrincipal(principal)
		if domain == "" {
			errHndlrs.GetOnIdentityError()(w, r, fmt.Errorf("authenticated principal %q has no domain", username))
			return nil
		}
		// A principal such as CORP\ or @corp has a domain but no user name;
		// handing it on would authenticate a request User reports as anonymous.
		if username == "" {
			errHndlrs.GetOnIdentityError()(w, r, fmt.Errorf("authenticated principal %q has no user name", principal))
			return nil
		}
		if !srvOpts.domainAllowed(domain) {
			errHndlrs.GetOnDomainNotAllowed()(w, r, fmt.Errorf("domain %q is not allowed", domain))
			return nil
		}

		ctx := context.WithValue(r.Context(), ContextKeyUsername, username)
		ctx = context.WithValue(ctx, ContextKeyUserDomain, domain)
		out := r.WithContext(ctx)
		ensureAuthenticated(out, srvOpts)

		// A final token proves the server's identity to the client (Kerberos
		// mutual authentication); send it with the response. Only now, after
		// the postcondition check: a refused request must not carry an AP-REP
		// telling the client its ticket was accepted.
		if len(outToken) > 0 {
			w.Header().Set(wwwAuthenticate, scheme+" "+base64.StdEncoding.EncodeToString(outToken))
		}
		return out
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if out := guardStep(w, r, errHndlrs, authenticate); out != nil {
				next.ServeHTTP(w, out)
			}
		})
	}
}

// handshakeSessionID is the key a connection's kept handshake is cached
// under.
func handshakeSessionID(connID uint64) string { return fmt.Sprintf("H%d", connID) }

// hasRestoredIdentity reports whether r already carries a whole identity -
// a username and the domain it authenticated from - so the authentication
// middleware can skip the handshake. A username alone is not enough.
func hasRestoredIdentity(r *http.Request) bool {
	username, _ := r.Context().Value(ContextKeyUsername).(string)
	domain, _ := r.Context().Value(ContextKeyUserDomain).(string)
	return username != "" && domain != ""
}
