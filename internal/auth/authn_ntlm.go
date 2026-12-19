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
	"github.com/alexbrainman/sspi/ntlm"
	"github.com/patrickmn/go-cache"
)

const (
	ntlmScheme = "NTLM"
	ntlmSpc    = ntlmScheme + " "
)

type SecPkgContext_Names struct {
	UserName *uint16
}

type ntlmServerContext interface {
	Update(outDesc, inDesc *sspi.SecBufferDesc) error
	Release() error
	GetUsername() (string, error)
}

type ntlmProvider interface {
	NewServerContext(creds *sspi.Credentials, flags uint32) ntlmServerContext
}

type defaultNtlmProvider struct{}

func (p *defaultNtlmProvider) NewServerContext(creds *sspi.Credentials, flags uint32) ntlmServerContext {
	return &sspiNtlmContext{sspi.NewServerContext(creds, flags)}
}

type sspiNtlmContext struct {
	*sspi.Context
}

func (c *sspiNtlmContext) Update(outDesc, inDesc *sspi.SecBufferDesc) error {
	return c.Context.Update(nil, outDesc, inDesc)
}

func (c *sspiNtlmContext) Release() error {
	return c.Context.Release()
}

func (c *sspiNtlmContext) GetUsername() (string, error) {
	return getSSPIUsername(c.Context.Handle)
}

func getSSPIUsername(sctxt *sspi.CtxtHandle) (string, error) {
	var n SecPkgContext_Names
	ret := sspi.QueryContextAttributes(sctxt, 1, (*byte)(unsafe.Pointer(&n)))
	if ret != sspi.SEC_E_OK {
		return "", ret
	}
	if n.UserName == nil {
		return "", errors.New("SSPI reported success but no user name")
	}
	defer sspi.FreeContextBuffer((*byte)(unsafe.Pointer(n.UserName)))
	return syscall.UTF16ToString((*[2 << 20]uint16)(unsafe.Pointer(n.UserName))[:]), nil
}

func NtlmAuthn(serverCreds *sspi.Credentials, opts AuthErrorHandlers, srvOpts ServerAuthOptions) func(http.Handler) http.Handler {
	authCache := cache.New(1*time.Minute, 2*time.Minute)
	opts.ApplyGeneralError()
	return ntlmAuthn(serverCreds, &defaultNtlmProvider{}, authCache, opts, srvOpts)
}

// ntlmSession owns one in-progress NTLM server context between the two legs
// of a handshake. mu serialises every use of the context, and released makes
// release idempotent: the handler, and the cache's eviction callback that the
// handler's own cache deletes trigger, may each ask for it.
type ntlmSession struct {
	mu       sync.Mutex
	ctx      ntlmServerContext
	released bool
}

// release frees the underlying SSPI context exactly once.
func (s *ntlmSession) release() {
	contract.Require(s != nil && s.ctx != nil, "release of a session that never had a context")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.released {
		s.released = true
		s.ctx.Release()
	}
}

func ntlmAuthn(serverCreds *sspi.Credentials, np ntlmProvider, authCache *cache.Cache, opts AuthErrorHandlers, srvOpts ServerAuthOptions) func(http.Handler) http.Handler {
	authCache.OnEvicted(func(k string, v interface{}) {
		if s, ok := v.(*ntlmSession); ok {
			s.release()
		}
	})

	// With binding off these are the flags this middleware has always used.
	acceptFlags := srvOpts.ChannelBinding.acceptFlags()

	// cbt carries the TLS channel bindings the client's token must match; it
	// is empty when channel binding is off.
	step := func(clientToken, cbt []byte, connID uint64) (username string, token []byte, authDone bool, err error) {
		var sess *ntlmSession
		var authID string

		if connID != 0 {
			authID = fmt.Sprintf("N%d", connID)
			if cached, found := authCache.Get(authID); found {
				sess, _ = cached.(*ntlmSession)
			}
		}
		if sess == nil {
			sess = &ntlmSession{ctx: np.NewServerContext(serverCreds, acceptFlags)}
		}
		contract.Invariant(sess.ctx != nil, "NTLM session has no server context")

		outputToken := make([]byte, ntlm.PackageInfo.MaxToken)
		outBuf := sspi.SecBuffer{BufferType: sspi.SECBUFFER_TOKEN, Buffer: &outputToken[0], BufferSize: uint32(len(outputToken))}
		outDesc := sspi.NewSecBufferDesc([]sspi.SecBuffer{outBuf})
		inDesc := tokenInput(clientToken, cbt)

		// Everything that touches the context happens under the session lock,
		// so two requests that reach the same session cannot use it at once,
		// and neither can use it after the other has finished with it.
		sess.mu.Lock()
		if sess.released {
			sess.mu.Unlock()
			return "", nil, false, errors.New("NTLM handshake on this connection has already ended")
		}
		err = sess.ctx.Update(outDesc, inDesc)
		authDone = (err == sspi.SEC_E_OK)
		var nameErr error
		if authDone {
			username, nameErr = sess.ctx.GetUsername()
		}
		n := outDesc.Buffers.BufferSize
		sess.mu.Unlock()

		if err != sspi.SEC_E_OK && err != sspi.SEC_I_CONTINUE_NEEDED {
			sess.release()
			return "", nil, false, err
		}

		if authDone {
			sess.release() // The identity has been read; the context is done.
			if nameErr != nil {
				return "", nil, true, nameErr
			}
			return username, nil, true, nil
		}

		if authID == "" {
			sess.release() // No ID to track the context under.
			return "", nil, false, fmt.Errorf("missing connection ID for NTLM auth")
		}
		var challenge []byte
		challenge, err = sspiToken(outputToken, n)
		if err == nil && len(challenge) == 0 {
			err = errors.New("NTLM handshake continues but SSPI produced no challenge")
		}
		if err != nil {
			sess.release()
			return "", nil, false, err
		}
		authCache.Set(authID, sess, cache.DefaultExpiration)
		return "", challenge, false, nil
	}

	// handleNTLM is step with its contract checked.
	handleNTLM := func(clientToken, cbt []byte, connID uint64) (string, []byte, bool, error) {
		contract.Require(len(clientToken) > 0, "handleNTLM needs a client token")
		username, token, authDone, err := step(clientToken, cbt, connID)
		// A finished handshake sends nothing back, and one still in progress
		// always has a challenge to send.
		contract.Ensure(!authDone || token == nil, "completed NTLM handshake produced a challenge")
		contract.Ensure(authDone || err != nil || len(token) > 0, "NTLM handshake in progress has no challenge to send")
		contract.Ensure(err == nil || username == "", "failed NTLM handshake reported a user")
		return username, token, authDone, err
	}

	// authenticate is the middleware's work on one request: it returns the
	// request to hand on, carrying the identity, or nil when it has answered
	// the request itself.
	authenticate := func(w http.ResponseWriter, r *http.Request) *http.Request {
		// A restored identity skips authentication only when it carries
		// its domain too; see hasRestoredIdentity.
		if hasRestoredIdentity(r) {
			return r
		}

		authHeader := r.Header.Get(authorization)
		var token64 string
		if strings.HasPrefix(authHeader, ntlmSpc) {
			token64 = authHeader[len(ntlmSpc):]
		}

		if token64 == "" {
			w.Header().Add(wwwAuthenticate, ntlmScheme)
			opts.GetOnUnauthorized()(w, r, fmt.Errorf("missing authentication header"))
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
			opts.GetOnInvalidToken()(w, r, err)
			return nil
		}

		// NTLM authenticates a connection that carries one request at a
		// time. HTTP/2 multiplexes requests over one connection, so a
		// handshake cannot be tied to it. The challenge above still goes
		// out over HTTP/2 - that is what makes a browser retry over
		// HTTP/1.1 - but a token is only accepted on HTTP/1.x.
		if r.ProtoMajor != 1 {
			w.Header().Add(wwwAuthenticate, ntlmScheme)
			opts.GetOnAuthFailed()(w, r, fmt.Errorf("NTLM authentication requires HTTP/1.1, got %s", r.Proto))
			return nil
		}

		connID, _ := r.Context().Value(ContextKeyConnID).(uint64)
		authID := fmt.Sprintf("N%d", connID)

		// Fail closed: with binding on, a request whose bindings cannot be
		// worked out is refused rather than authenticated unbound.
		cbt, err := requestChannelBindings(r, srvOpts.ChannelBinding)
		if err != nil {
			opts.GetOnAuthFailed()(w, r, err)
			return nil
		}

		username, outputToken, authDone, err := handleNTLM(clientToken, cbt, connID)

		if err != nil {
			authCache.Delete(authID)
			if authDone {
				// The handshake succeeded; only the name could not be read.
				opts.GetOnIdentityError()(w, r, err)
			} else {
				opts.GetOnAuthFailed()(w, r, err)
			}
			return nil
		}

		if !authDone {
			w.Header().Set(wwwAuthenticate, ntlmScheme+" "+base64.StdEncoding.EncodeToString(outputToken))
			opts.GetOnUnauthorized()(w, r, fmt.Errorf("negotiation in progress"))
			return nil
		}

		// Auth is complete, remove from cache.
		authCache.Delete(authID)

		principal := username
		domain, username := SplitPrincipal(principal)
		if domain == "" {
			opts.GetOnIdentityError()(w, r, fmt.Errorf("authenticated principal %q has no domain", username))
			return nil
		}
		// A principal such as CORP\ has a domain but no user name; handing it
		// on would authenticate a request User reports as anonymous.
		if username == "" {
			opts.GetOnIdentityError()(w, r, fmt.Errorf("authenticated principal %q has no user name", principal))
			return nil
		}
		if !srvOpts.domainAllowed(domain) {
			opts.GetOnDomainNotAllowed()(w, r, fmt.Errorf("domain %q is not allowed", domain))
			return nil
		}

		ctx := context.WithValue(r.Context(), ContextKeyUsername, username)
		ctx = context.WithValue(ctx, ContextKeyUserDomain, domain)
		out := r.WithContext(ctx)
		ensureAuthenticated(out, srvOpts)
		return out
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if out := guardStep(w, r, opts, authenticate); out != nil {
				next.ServeHTTP(w, out)
			}
		})
	}
}
