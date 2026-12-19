// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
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

type kerberosServerContext interface {
	// Update hands SSPI one client token, with the channel bindings cbt when
	// binding is on, and returns whether the context is complete and the
	// token to send back: a continuation challenge, or on completion the
	// mutual-authentication reply.
	Update(clientToken, cbt []byte) (done bool, out []byte, err error)
	GetUsername() (string, error)
	// PackageName names the security package Negotiate settled on.
	PackageName() (string, error)
	Release() error
}

// kerberosProvider starts a server context. flags are the
// AcceptSecurityContext requirements; the first token's channel bindings
// decide them.
type kerberosProvider interface {
	NewServerContext(creds *sspi.Credentials, flags uint32) kerberosServerContext
}

type defaultKerberosProvider struct{}

func (p *defaultKerberosProvider) NewServerContext(creds *sspi.Credentials, flags uint32) kerberosServerContext {
	return &sspiKerberosContext{c: sspi.NewServerContext(creds, flags)}
}

// sspiKerberosContext is a server context accepted directly through SSPI, so
// that a token can carry channel bindings and a handshake can run over more
// than one leg.
type sspiKerberosContext struct {
	c *sspi.Context
}

func (k *sspiKerberosContext) Update(clientToken, cbt []byte) (bool, []byte, error) {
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

func (k *sspiKerberosContext) Release() error { return k.c.Release() }

// secpkgAttrNativeNames is SECPKG_ATTR_NATIVE_NAMES.
const secpkgAttrNativeNames = 13

// secEUnsupportedFunction is SEC_E_UNSUPPORTED_FUNCTION, which the sspi
// library does not name.
const secEUnsupportedFunction = syscall.Errno(0x80090302)

// secpkgAttrPackageInfo and secpkgAttrNegotiationInfo are
// SECPKG_ATTR_PACKAGE_INFO and SECPKG_ATTR_NEGOTIATION_INFO.
const (
	secpkgAttrPackageInfo     = 10
	secpkgAttrNegotiationInfo = 12
)

// GetUsername mirrors kerberos.ServerContext.GetUsername in the sspi library,
// so a Kerberos name has the "user@REALM" form. A package that does not
// answer SECPKG_ATTR_NATIVE_NAMES - NTLM, which the middleware then refuses -
// is asked for SECPKG_ATTR_NAMES ("DOMAIN\user") instead.
func (k *sspiKerberosContext) GetUsername() (string, error) {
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
func (k *sspiKerberosContext) PackageName() (string, error) {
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

// kerberosPackage is the only package the Kerberos middleware accepts.
// Negotiate can settle on NTLM, which is what WithNTLM is for; the Kerberos
// middleware refuses it rather than downgrade silently.
const kerberosPackage = "Kerberos"

// kerberosSession owns one in-progress Negotiate server context between the
// legs of a multi-leg handshake, the same way ntlmSession does for NTLM.
type kerberosSession struct {
	mu       sync.Mutex
	ctx      kerberosServerContext
	released bool
}

func (s *kerberosSession) release() {
	contract.Require(s != nil && s.ctx != nil, "release of a session that never had a context")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.released {
		s.released = true
		_ = s.ctx.Release()
	}
}

func KerberosAuthn(serverCreds *sspi.Credentials, opts AuthErrorHandlers, srvOpts ServerAuthOptions) func(http.Handler) http.Handler {
	opts.ApplyGeneralError()
	return kerberosAuthn(serverCreds, &defaultKerberosProvider{}, cache.New(1*time.Minute, 2*time.Minute), kerberosPackage, opts, srvOpts)
}

// kerberosAuthn accepts SPNEGO tokens. A handshake that SSPI completes in one
// leg - the usual Kerberos case - needs nothing more. One that SSPI leaves
// incomplete gets its continuation token back in a 401 challenge, and the
// context is kept, keyed by connection ID, for the client's next token on
// the same connection. That needs the connection IDs ConfigureNTLM assigns
// and HTTP/1.x, as NTLM does; without them a multi-leg handshake is refused.
//
// wantPackage is the package the completed context must have used; anything
// else is refused. Only tests pass something other than kerberosPackage.
func kerberosAuthn(serverCreds *sspi.Credentials, kp kerberosProvider, sessions *cache.Cache, wantPackage string, errHndlrs AuthErrorHandlers, srvOpts ServerAuthOptions) func(http.Handler) http.Handler {
	sessions.OnEvicted(func(_ string, v interface{}) {
		if s, ok := v.(*kerberosSession); ok {
			s.release()
		}
	})

	// authenticate is the middleware's work on one request: it returns the
	// request to hand on, carrying the identity, or nil when it has answered
	// the request itself.
	authenticate := func(w http.ResponseWriter, r *http.Request) *http.Request {
		// A restored identity skips authentication only when it is whole:
		// a username without the domain it came from cannot be told apart
		// from a same-named account of another domain, so it is
		// authenticated again.
		if hasRestoredIdentity(r) {
			return r
		}

		authHeader := r.Header.Get(authorization)
		if !strings.HasPrefix(authHeader, negotiateSpc) {
			w.Header().Set(wwwAuthenticate, negotiate)
			errHndlrs.GetOnUnauthorized()(w, r, fmt.Errorf("requesting client to negotiate kerberos authentication"))
			return nil
		}

		token64 := authHeader[tokenOffset:]
		clientToken, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token64))
		// An empty token is never valid; refuse it before it reaches SSPI.
		if err == nil && len(clientToken) == 0 {
			err = errors.New("empty authentication token")
		}
		if err != nil {
			errHndlrs.GetOnInvalidToken()(w, r, err)
			return nil
		}

		// Fail closed: with binding on, a request whose bindings cannot be
		// worked out is refused rather than authenticated unbound.
		cbt, err := requestChannelBindings(r, srvOpts.ChannelBinding)
		if err != nil {
			errHndlrs.GetOnAuthFailed()(w, r, err)
			return nil
		}
		acceptFlags := uint32(sspi.ASC_REQ_CONNECTION)
		if len(cbt) > 0 {
			acceptFlags = srvOpts.ChannelBinding.acceptFlags()
		}

		// A continuation is only ever looked up on the connection that
		// received the challenge, and only over HTTP/1.x, where a
		// connection carries one request at a time.
		connID, _ := r.Context().Value(ContextKeyConnID).(uint64)
		trackable := connID != 0 && r.ProtoMajor == 1
		var sessID string
		var sess *kerberosSession
		if trackable {
			sessID = fmt.Sprintf("K%d", connID)
			if v, found := sessions.Get(sessID); found {
				sess, _ = v.(*kerberosSession)
			}
		}
		// end drops the handshake: the cache entry, whose eviction
		// releases it, and the context itself, which may not be cached.
		end := func() {
			if sessID != "" {
				sessions.Delete(sessID)
			}
			sess.release()
		}
		if sess == nil {
			sess = &kerberosSession{ctx: kp.NewServerContext(serverCreds, acceptFlags)}
		}
		contract.Invariant(sess.ctx != nil, "negotiate session has no server context")

		sess.mu.Lock()
		if sess.released {
			sess.mu.Unlock()
			end()
			errHndlrs.GetOnAuthFailed()(w, r, errors.New("negotiate handshake on this connection has already ended"))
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
			if !trackable || len(outToken) == 0 {
				end()
				errHndlrs.GetOnAuthFailed()(w, r, errors.New("negotiate handshake needs another leg, which requires HTTP/1.1 and the connection IDs ConfigureNTLM assigns"))
				return nil
			}
			contract.Invariant(sessID != "", "a trackable handshake has no session ID")
			sessions.Set(sessID, sess, cache.DefaultExpiration)
			w.Header().Set(wwwAuthenticate, negotiate+" "+base64.StdEncoding.EncodeToString(outToken))
			errHndlrs.GetOnUnauthorized()(w, r, errors.New("negotiation in progress"))
			return nil
		}

		// The context is only needed to read the identity.
		end()

		if pkgErr != nil {
			errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("cannot tell which security package authenticated the client: %w", pkgErr))
			return nil
		}
		if !strings.EqualFold(pkg, wantPackage) {
			errHndlrs.GetOnAuthFailed()(w, r, fmt.Errorf("client authenticated with %s, not %s", pkg, wantPackage))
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

		// The final token proves the server's identity to the client
		// (mutual authentication); send it with the response.
		if len(outToken) > 0 {
			w.Header().Set(wwwAuthenticate, negotiate+" "+base64.StdEncoding.EncodeToString(outToken))
		}

		ctx := context.WithValue(r.Context(), ContextKeyUsername, username)
		ctx = context.WithValue(ctx, ContextKeyUserDomain, domain)
		out := r.WithContext(ctx)
		ensureAuthenticated(out, srvOpts)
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

// hasRestoredIdentity reports whether r already carries a whole identity -
// a username and the domain it authenticated from - so the authentication
// middleware can skip the handshake. A username alone is not enough.
func hasRestoredIdentity(r *http.Request) bool {
	username, _ := r.Context().Value(ContextKeyUsername).(string)
	domain, _ := r.Context().Value(ContextKeyUserDomain).(string)
	return username != "" && domain != ""
}
