// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/akennis/gwim/internal/contract"
)

// guardStep runs one middleware's own work on a request - everything up to,
// but not including, handing the request on - and returns the request to
// hand on, or nil when step has already answered it.
//
// A contract violation inside step is a bug in this package. It is answered
// with OnInternalError and the request is not handed on: the request fails
// closed. next.ServeHTTP deliberately runs outside the guard, so a panic in
// the application's own handler keeps its original stack and its usual
// treatment by net/http.
func guardStep(w http.ResponseWriter, r *http.Request, h AuthErrorHandlers, step func(http.ResponseWriter, *http.Request) *http.Request) (out *http.Request) {
	defer func() {
		if v := contract.AsViolation(recover()); v != nil {
			out = nil
			debugf("refusing request to %s: %v", r.URL.Path, v)
			h.GetOnInternalError()(w, r, v)
		}
	}()
	return step(w, r)
}

// ensureAuthenticated checks what an authentication middleware promises for
// a request it has just authenticated, before handing it on: a username, the
// lower-cased domain it came from, and a domain the allow-list admits. Each
// of these is checked on the way in; this is the last line of defence that
// keeps a later edit from handing on a request that was never whole.
func ensureAuthenticated(r *http.Request, srvOpts ServerAuthOptions) {
	username, _ := r.Context().Value(ContextKeyUsername).(string)
	domain, _ := r.Context().Value(ContextKeyUserDomain).(string)
	contract.Ensure(username != "", "authenticated request carries no username")
	contract.Ensure(username == strings.ToLower(username), "authenticated username is not normalised")
	contract.Ensure(domain != "", "authenticated request carries no domain")
	contract.Ensure(domain == strings.ToLower(domain), "authenticated domain is not lower-cased")
	contract.Ensure(srvOpts.domainAllowed(domain), "authenticated domain is outside the allow-list")
}

// sspiToken returns the token SSPI reports having written into buf: its
// first n bytes. A length beyond the buffer the call was given is refused
// rather than sliced, which would read memory that is not the token.
func sspiToken(buf []byte, n uint32) ([]byte, error) {
	if uint64(n) > uint64(len(buf)) {
		return nil, fmt.Errorf("SSPI reported a %d-byte token in a %d-byte buffer", n, len(buf))
	}
	return buf[:n], nil
}

// valid reports whether m is one of the defined channel binding modes.
func (m ChannelBindingMode) valid() bool {
	switch m {
	case ChannelBindingOff, ChannelBindingWhenSupported, ChannelBindingRequired:
		return true
	}
	return false
}

// Validate reports an error for a ChannelBindingMode that is not one of the
// defined constants.
func (m ChannelBindingMode) Validate() error {
	if !m.valid() {
		return fmt.Errorf("gwim: unknown channel binding mode %d", int(m))
	}
	return nil
}

// Validate reports an error for options that no middleware can honour.
func (o ServerAuthOptions) Validate() error {
	return o.ChannelBinding.Validate()
}
