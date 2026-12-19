// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"

	"github.com/akennis/gwim/internal/contract"
	"github.com/alexbrainman/sspi"
)

// ChannelBindingMode selects how the inbound authentication middleware binds
// an authentication to the TLS channel it arrived on (Extended Protection for
// Authentication). Binding stops an authentication captured elsewhere from
// being relayed to this server.
type ChannelBindingMode int

const (
	// ChannelBindingOff performs no channel binding. This is the default.
	ChannelBindingOff ChannelBindingMode = iota
	// ChannelBindingWhenSupported rejects a client whose binding is wrong or,
	// for a client that supports channel binding, absent - but still accepts
	// a client that predates channel binding altogether.
	ChannelBindingWhenSupported
	// ChannelBindingRequired rejects every client that does not present the
	// correct binding.
	ChannelBindingRequired
)

// ascReqAllowMissingBindings is ASC_REQ_ALLOW_MISSING_BINDINGS from sspi.h,
// which the sspi package does not export.
const ascReqAllowMissingBindings = 0x10000000

// ServerCertHolder records the certificate a TLS connection presented to its
// client. One is attached to each connection by ConfigureServerCertCapture.
type ServerCertHolder struct {
	leaf atomic.Pointer[x509.Certificate]
}

// Store records the certificate presented on the connection.
func (h *ServerCertHolder) Store(c *x509.Certificate) { h.leaf.Store(c) }

// Load returns the certificate presented on the connection, or nil if the
// handshake has not selected one.
func (h *ServerCertHolder) Load() *x509.Certificate { return h.leaf.Load() }

// ConfigureServerCertCapture makes server record, for every TLS connection,
// the certificate it presented, which the middleware needs to compute the
// channel binding. server.TLSConfig must already be set, with GetCertificate,
// at most one entry in Certificates, or both.
//
// Two things change on the config. Certificate selection moves entirely into
// GetCertificate - a static certificate is served from there and Certificates
// is emptied - because crypto/tls skips GetCertificate for clients that send
// no server name whenever Certificates is populated, and the certificate would
// go unrecorded. And TLS session resumption is switched off: a resumed
// handshake presents no certificate, so there would be nothing to record.
func ConfigureServerCertCapture(server *http.Server) error {
	if server == nil {
		return fmt.Errorf("gwim: channel binding needs a non-nil *http.Server")
	}
	cfg := server.TLSConfig
	if cfg == nil {
		return fmt.Errorf("gwim: channel binding requires server.TLSConfig to be set first")
	}
	if cfg.GetConfigForClient != nil {
		return fmt.Errorf("gwim: channel binding does not support tls.Config.GetConfigForClient")
	}
	orig := cfg.GetCertificate
	static := cfg.Certificates
	if len(static) > 1 {
		return fmt.Errorf("gwim: channel binding supports at most one entry in tls.Config.Certificates, found %d; select between certificates in GetCertificate instead", len(static))
	}
	if orig == nil && len(static) == 0 {
		return fmt.Errorf("gwim: channel binding needs tls.Config.GetCertificate or one certificate in tls.Config.Certificates")
	}

	cfg.SessionTicketsDisabled = true
	cfg.Certificates = nil
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		var cert *tls.Certificate
		var err error
		// The same order crypto/tls itself follows: the callback when there
		// is no static certificate or the client named a server, then the
		// static certificate.
		if orig != nil && (len(static) == 0 || hello.ServerName != "") {
			if cert, err = orig(hello); err != nil {
				return nil, err
			}
		}
		if cert == nil && len(static) == 1 {
			cert = &static[0]
		}
		if cert == nil || len(cert.Certificate) == 0 {
			// Nothing usable to serve or record; crypto/tls reports it.
			return cert, nil
		}
		// net/http hands the connection's context to the handshake, so the
		// holder placed there by ConnContext below is reachable from here.
		if h, ok := hello.Context().Value(ContextKeyServerCert).(*ServerCertHolder); ok {
			leaf := cert.Leaf
			if leaf == nil {
				if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
					return nil, fmt.Errorf("gwim: cannot parse the server certificate for channel binding: %w", err)
				}
			}
			h.Store(leaf)
		}
		return cert, nil
	}

	existing := server.ConnContext
	server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if existing != nil {
			ctx = existing(ctx, c)
		}
		return context.WithValue(ctx, ContextKeyServerCert, &ServerCertHolder{})
	}
	return nil
}

// acceptFlags returns the AcceptSecurityContext requirement flags for mode.
func (m ChannelBindingMode) acceptFlags() uint32 {
	contract.Requiref(m.valid(), "unknown channel binding mode %d", int(m))
	flags := uint32(sspi.ASC_REQ_CONNECTION | sspi.ASC_REQ_REPLAY_DETECT)
	if m == ChannelBindingWhenSupported {
		flags |= ascReqAllowMissingBindings
	}
	return flags
}

// requestChannelBindings returns the channel bindings for the TLS connection
// r arrived on, or nil when mode is ChannelBindingOff. With binding on, any
// failure to work the bindings out is an error: the caller must refuse the
// request rather than authenticate it unbound.
func requestChannelBindings(r *http.Request, mode ChannelBindingMode) ([]byte, error) {
	contract.Requiref(mode.valid(), "unknown channel binding mode %d", int(mode))
	cbt, err := connChannelBindings(r, mode)
	// Fail closed: with binding on, the caller either gets bindings to hand
	// SSPI or an error that refuses the request - never neither, which would
	// authenticate the request unbound.
	contract.Ensure(mode == ChannelBindingOff || err != nil || len(cbt) > 0,
		"channel binding is on but neither bindings nor an error were produced")
	contract.Ensure(mode != ChannelBindingOff || (cbt == nil && err == nil),
		"channel binding is off but bindings or an error were produced")
	return cbt, err
}

// connChannelBindings is the unchecked body of requestChannelBindings.
func connChannelBindings(r *http.Request, mode ChannelBindingMode) ([]byte, error) {
	if mode == ChannelBindingOff {
		return nil, nil
	}
	holder, _ := r.Context().Value(ContextKeyServerCert).(*ServerCertHolder)
	var leaf *x509.Certificate
	if holder != nil {
		leaf = holder.Load()
	}
	if leaf == nil {
		return nil, fmt.Errorf("channel binding is enabled but no TLS server certificate was recorded for this connection (is ConfigureChannelBinding applied to the server, and is the connection TLS?)")
	}
	return createChannelBindings(leaf)
}

// tokenInput builds the AcceptSecurityContext input: the client's token and,
// when cbt is non-empty, the channel bindings it must match.
func tokenInput(token, cbt []byte) *sspi.SecBufferDesc {
	bufs := make([]sspi.SecBuffer, 2)
	bufs[0].Set(sspi.SECBUFFER_TOKEN, token)
	desc := &sspi.SecBufferDesc{Version: sspi.SECBUFFER_VERSION, BuffersCount: 1, Buffers: &bufs[0]}
	if len(cbt) > 0 {
		bufs[1].Set(sspi.SECBUFFER_CHANNEL_BINDINGS, cbt)
		desc.BuffersCount = 2
	}
	return desc
}
