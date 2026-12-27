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
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/patrickmn/go-cache"
)

// onConn returns r as it would arrive over TLS on connection id of a server
// that ConfigureServer prepared with channel binding off.
func onConn(r *http.Request, id uint64) *http.Request {
	r = r.WithContext(context.WithValue(r.Context(), ContextKeyConnID, id))
	if r.TLS == nil {
		r.TLS = &tls.ConnectionState{}
	}
	return r
}

// overTLS returns r as it would arrive over TLS, on no particular server.
func overTLS(r *http.Request) *http.Request {
	r.TLS = &tls.ConnectionState{}
	return r
}

// onUnboundConn returns r as it would arrive on a server ConfigureServer
// prepared with channel binding on, over a connection that recorded no
// certificate - plain HTTP, say.
func onUnboundConn(r *http.Request) *http.Request {
	return onConn(r.WithContext(context.WithValue(r.Context(), ContextKeyServerCert, &ServerCertHolder{})), 1)
}

func TestConfigureServer_RefusesBadArguments(t *testing.T) {
	if err := ConfigureServer(nil, ChannelBindingOff); err == nil {
		t.Error("ConfigureServer(nil) succeeded")
	}
	if err := ConfigureServer(&http.Server{}, ChannelBindingMode(42)); err == nil {
		t.Error("an unknown channel binding mode was accepted")
	}
	// Channel binding needs a TLS config to capture certificates from.
	if err := ConfigureServer(&http.Server{}, ChannelBindingRequired); err == nil {
		t.Error("channel binding was configured on a server with no TLSConfig")
	}
}

// Every connection gets its own non-zero ID, and a ConnContext already on the
// server keeps running.
func TestConfigureServer_AssignsConnectionIDs(t *testing.T) {
	type key struct{}
	srv := &http.Server{ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, key{}, "kept")
	}}
	if err := ConfigureServer(srv, ChannelBindingOff); err != nil {
		t.Fatal(err)
	}
	if srv.TLSConfig != nil {
		t.Error("ConfigureServer touched TLS with channel binding off")
	}
	seen := map[uint64]bool{}
	for i := 0; i < 3; i++ {
		ctx := srv.ConnContext(context.Background(), nil)
		id, _ := ctx.Value(ContextKeyConnID).(uint64)
		if id == 0 || seen[id] {
			t.Fatalf("connection %d got ID %d (seen: %v)", i, id, seen)
		}
		seen[id] = true
		if ctx.Value(key{}) != "kept" {
			t.Error("the existing ConnContext was dropped")
		}
	}
}

func TestConfigureServer_ChannelBindingCapturesCertificates(t *testing.T) {
	cert := testCert(t, x509.ECDSAWithSHA256)
	srv := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	if err := ConfigureServer(srv, ChannelBindingWhenSupported); err != nil {
		t.Fatal(err)
	}
	cfg := srv.TLSConfig
	if cfg.GetCertificate == nil || len(cfg.Certificates) != 0 || !cfg.SessionTicketsDisabled {
		t.Errorf("TLS config not prepared for capture: GetCertificate set %v, %d static certificates, tickets disabled %v",
			cfg.GetCertificate != nil, len(cfg.Certificates), cfg.SessionTicketsDisabled)
	}
	ctx := srv.ConnContext(context.Background(), nil)
	if id, _ := ctx.Value(ContextKeyConnID).(uint64); id == 0 {
		t.Error("no connection ID")
	}
	if h, _ := ctx.Value(ContextKeyServerCert).(*ServerCertHolder); h == nil {
		t.Error("no certificate holder")
	}
}

func TestServerConnection(t *testing.T) {
	bare := httptest.NewRequest("GET", "/", nil)
	for _, tt := range []struct {
		name string
		r    *http.Request
		mode ChannelBindingMode
		ok   bool
	}{
		{"NotConfigured", bare, ChannelBindingOff, false},
		{"ZeroID", onConn(bare, 0), ChannelBindingOff, false},
		{"Configured", onConn(bare, 9), ChannelBindingOff, true},
		{"BindingWithoutCapture", onConn(bare, 9), ChannelBindingRequired, false},
		{"BindingWithCapture", onUnboundConn(bare), ChannelBindingRequired, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id, err := serverConnection(tt.r, tt.mode)
			if tt.ok {
				if err != nil || id == 0 {
					t.Errorf("id %d, err %v; want an ID", id, err)
				}
				return
			}
			if !errors.Is(err, ErrServerNotConfigured) || id != 0 {
				t.Errorf("id %d, err %v; want ErrServerNotConfigured", id, err)
			}
		})
	}
}

// On a server ConfigureServer did not prepare, both middlewares refuse every
// request through OnServerNotConfigured before touching SSPI - including a
// request with a restored identity and one with no credentials at all.
func TestMiddlewares_RefuseUnconfiguredServer(t *testing.T) {
	token := base64.StdEncoding.EncodeToString([]byte("token"))
	type mw struct {
		name   string
		build  func(AuthErrorHandlers) func(http.Handler) http.Handler
		header string
		calls  func() int
	}
	kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: "alice@CORP"}, authDone: true}
	np := &mockNtlmProvider{}
	mws := []mw{
		{"Kerberos", func(h AuthErrorHandlers) func(http.Handler) http.Handler {
			return testKerberosAuthn(kp, h, ServerAuthOptions{})
		}, "Negotiate " + token, func() int { return kp.calls }},
		{"NTLM", func(h AuthErrorHandlers) func(http.Handler) http.Handler {
			return negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, h, ServerAuthOptions{})
		}, "NTLM " + token, func() int { return np.index }},
	}
	requests := map[string]func(header string) *http.Request{
		"WithToken": func(header string) *http.Request {
			r := overTLS(httptest.NewRequest("GET", "/", nil))
			r.Header.Set(authorization, header)
			return r
		},
		"Anonymous": func(string) *http.Request { return overTLS(httptest.NewRequest("GET", "/", nil)) },
		"RestoredIdentity": func(string) *http.Request {
			r := overTLS(httptest.NewRequest("GET", "/", nil))
			return r.WithContext(withIdentity(r.Context(), "alice", "corp"))
		},
	}
	for _, m := range mws {
		for name, newReq := range requests {
			t.Run(m.name+"/"+name, func(t *testing.T) {
				var got error
				h := AuthErrorHandlers{OnServerNotConfigured: func(w http.ResponseWriter, r *http.Request, err error) {
					got = err
					w.WriteHeader(http.StatusServiceUnavailable)
				}}
				rr := httptest.NewRecorder()
				m.build(h)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Error("next handler reached")
				})).ServeHTTP(rr, newReq(m.header))
				if rr.Code != http.StatusServiceUnavailable || !errors.Is(got, ErrServerNotConfigured) {
					t.Errorf("status %d, err %v; want OnServerNotConfigured with ErrServerNotConfigured", rr.Code, got)
				}
				if n := m.calls(); n != 0 {
					t.Errorf("SSPI reached %d times", n)
				}
			})
		}
	}
}

// Without a specific handler the refusal uses the default 500, even when
// OnGeneralError is set: its error carries configuration details that a
// catch-all might echo to the client.
func TestOnServerNotConfigured_Fallbacks(t *testing.T) {
	general := AuthErrorHandlers{OnGeneralError: func(w http.ResponseWriter, r *http.Request, err error) {
		w.WriteHeader(http.StatusTeapot)
	}}
	general.ApplyGeneralError()
	for name, tt := range map[string]struct {
		h    AuthErrorHandlers
		want int
	}{
		"General": {general, http.StatusInternalServerError},
		"Default": {AuthErrorHandlers{}, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			kp := &mockKerberosProvider{}
			rr := httptest.NewRecorder()
			testKerberosAuthn(kp, tt.h, ServerAuthOptions{})(http.NotFoundHandler()).ServeHTTP(rr, overTLS(httptest.NewRequest("GET", "/", nil)))
			if rr.Code != tt.want {
				t.Errorf("status %d, want %d", rr.Code, tt.want)
			}
		})
	}
}

// Calling ConfigureServer a second time - with the same mode or another -
// leaves a server that still works: every connection gets its own non-zero
// ID, and when either call turned capture on, the presented certificate is
// recorded and the request passes the check of the stricter mode.
func TestConfigureServer_TwiceStillWorks(t *testing.T) {
	cert := testCert(t, x509.ECDSAWithSHA256)
	for name, modes := range map[string][2]ChannelBindingMode{
		"OffThenOff":           {ChannelBindingOff, ChannelBindingOff},
		"OffThenRequired":      {ChannelBindingOff, ChannelBindingRequired},
		"RequiredThenOff":      {ChannelBindingRequired, ChannelBindingOff},
		"RequiredThenRequired": {ChannelBindingRequired, ChannelBindingRequired},
	} {
		t.Run(name, func(t *testing.T) {
			strictest := max(modes[0], modes[1])
			type seen struct {
				id   uint64
				leaf *x509.Certificate
				err  error
			}
			got := make(chan seen, 2)
			srv := &http.Server{
				TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var s seen
					s.id, s.err = serverConnection(r, strictest)
					if h, ok := r.Context().Value(ContextKeyServerCert).(*ServerCertHolder); ok {
						s.leaf = h.Load()
					}
					got <- s
				}),
			}
			for _, m := range modes {
				if err := ConfigureServer(srv, m); err != nil {
					t.Fatalf("ConfigureServer(%v): %v", m, err)
				}
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go srv.ServeTLS(ln, "", "")
			t.Cleanup(func() { srv.Close() })

			pool := x509.NewCertPool()
			pool.AddCert(cert.Leaf)
			// One connection per request, so the two IDs must differ.
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}
			t.Cleanup(tr.CloseIdleConnections)
			var ids []uint64
			for i := 0; i < 2; i++ {
				resp, err := (&http.Client{Transport: tr}).Get("https://" + ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				s := <-got
				if s.err != nil {
					t.Fatalf("request %d failed the configuration check: %v", i+1, s.err)
				}
				if strictest != ChannelBindingOff && (s.leaf == nil || !s.leaf.Equal(cert.Leaf)) {
					t.Errorf("request %d: recorded certificate %v, want the one presented", i+1, s.leaf)
				}
				ids = append(ids, s.id)
			}
			if ids[0] == 0 || ids[0] == ids[1] {
				t.Errorf("connection IDs %v, want two distinct non-zero IDs", ids)
			}
		})
	}
}
