// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	"github.com/alexbrainman/sspi/ntlm"
	"github.com/patrickmn/go-cache"
)

// testCert returns a self-signed certificate for 127.0.0.1.
func testCert(t *testing.T, alg x509.SignatureAlgorithm) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(time.Now().UnixNano()),
		Subject:            pkix.Name{CommonName: "gwim-test"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:           []string{"localhost"},
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: alg,
	}
	var der []byte
	var key any
	switch alg {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		key = k
		if der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k); err != nil {
			t.Fatal(err)
		}
	default:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = k
		if der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k); err != nil {
			t.Fatal(err)
		}
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestCreateChannelBindings_HashFollowsSignatureAlgorithm(t *testing.T) {
	const prefix = "tls-server-end-point:"
	tests := []struct {
		name string
		alg  x509.SignatureAlgorithm
		sum  func([]byte) []byte
	}{
		{"SHA256WithRSA", x509.SHA256WithRSA, func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }},
		{"SHA384WithRSA", x509.SHA384WithRSA, func(b []byte) []byte { h := sha512.Sum384(b); return h[:] }},
		{"SHA512WithRSA", x509.SHA512WithRSA, func(b []byte) []byte { h := sha512.Sum512(b); return h[:] }},
		{"ECDSAWithSHA256", x509.ECDSAWithSHA256, func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }},
		{"ECDSAWithSHA384", x509.ECDSAWithSHA384, func(b []byte) []byte { h := sha512.Sum384(b); return h[:] }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leaf := testCert(t, tt.alg).Leaf
			got, err := createChannelBindings(leaf)
			if err != nil {
				t.Fatal(err)
			}
			want := append([]byte(prefix), tt.sum(leaf.Raw)...)
			if len(got) != 32+len(want) {
				t.Fatalf("length = %d, want %d", len(got), 32+len(want))
			}
			if !bytes.Equal(got[32:], want) {
				t.Errorf("application data does not carry the %s digest of the certificate", tt.name)
			}
			if n := binary.LittleEndian.Uint32(got[24:28]); int(n) != len(want) {
				t.Errorf("ApplicationDataLen = %d, want %d", n, len(want))
			}
			if off := binary.LittleEndian.Uint32(got[28:32]); off != 32 {
				t.Errorf("ApplicationDataOffset = %d, want 32", off)
			}
		})
	}
}

func TestChannelBindingMode_AcceptFlags(t *testing.T) {
	base := uint32(sspi.ASC_REQ_CONNECTION | sspi.ASC_REQ_REPLAY_DETECT)
	if got := ChannelBindingOff.acceptFlags(); got != base {
		t.Errorf("Off flags = %#x, want %#x", got, base)
	}
	if got := ChannelBindingRequired.acceptFlags(); got != base {
		t.Errorf("Required flags = %#x, want %#x", got, base)
	}
	if got := ChannelBindingWhenSupported.acceptFlags(); got != base|0x10000000 {
		t.Errorf("WhenSupported flags = %#x, want %#x", got, base|0x10000000)
	}
}

func TestConfigureServerCertCapture_Validation(t *testing.T) {
	cert := testCert(t, x509.ECDSAWithSHA256)
	tests := []struct {
		name    string
		cfg     *tls.Config
		wantErr bool
	}{
		{"no TLSConfig", nil, true},
		{"no certificate source", &tls.Config{}, true},
		{"two static certificates", &tls.Config{Certificates: []tls.Certificate{cert, cert}}, true},
		{"GetConfigForClient", &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }}, true},
		{"one static certificate", &tls.Config{Certificates: []tls.Certificate{cert}}, false},
		{"GetCertificate with one static certificate", &tls.Config{Certificates: []tls.Certificate{cert}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }}, false},
		{"GetCertificate with two static certificates", &tls.Config{Certificates: []tls.Certificate{cert, cert}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }}, true},
		{"GetCertificate", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ConfigureServerCertCapture(&http.Server{TLSConfig: tt.cfg})
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && !tt.cfg.SessionTicketsDisabled {
				t.Error("session resumption was left on")
			}
		})
	}
}

// bindingServer starts a real TLS server (not httptest's, which injects its own
// certificate) serving h, optionally configured for certificate capture, and
// returns its URL with a transport that trusts it. The URL uses the IP
// address, so the client sends no server name.
func bindingServer(t *testing.T, cert tls.Certificate, useGetCertificate bool, capture bool, h http.Handler) (string, *http.Transport) {
	t.Helper()
	srv := &http.Server{Handler: h, TLSConfig: &tls.Config{}}
	if useGetCertificate {
		srv.TLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
	} else {
		srv.TLSConfig.Certificates = []tls.Certificate{cert}
	}
	// Without capture the server is prepared as for a provider with binding
	// off, so a middleware that has it on finds the server misconfigured.
	prepareFor := ChannelBindingOff
	if capture {
		prepareFor = ChannelBindingRequired
	}
	if err := ConfigureServer(srv, prepareFor); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })

	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: pool, ClientSessionCache: tls.NewLRUClientSessionCache(8)},
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return "https://" + ln.Addr().String(), tr
}

// The holder attached by ConnContext must be visible both to GetCertificate
// (through the handshake context) and to request handlers, on every
// connection - including ones a client would otherwise resume.
func TestConfigureServerCertCapture_RecordsPresentedCertificate(t *testing.T) {
	for _, useGetCertificate := range []bool{false, true} {
		name := "StaticCertificate"
		if useGetCertificate {
			name = "GetCertificate"
		}
		t.Run(name, func(t *testing.T) {
			cert := testCert(t, x509.ECDSAWithSHA256)
			var recorded atomic.Pointer[x509.Certificate]
			var requests atomic.Int32
			url, tr := bindingServer(t, cert, useGetCertificate, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				recorded.Store(nil)
				if h, ok := r.Context().Value(ContextKeyServerCert).(*ServerCertHolder); ok {
					recorded.Store(h.Load())
				}
			}))
			client := &http.Client{Transport: tr}

			// Three separate connections; the 2nd and 3rd would resume the TLS
			// session if resumption were left on.
			for i := 1; i <= 3; i++ {
				resp, err := client.Get(url)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.TLS.DidResume {
					t.Errorf("connection %d resumed a TLS session", i)
				}
				got := recorded.Load()
				if got == nil {
					t.Fatalf("connection %d: no certificate recorded", i)
				}
				if !got.Equal(resp.TLS.PeerCertificates[0]) {
					t.Errorf("connection %d: recorded certificate is not the one the client saw", i)
				}
				tr.CloseIdleConnections()
			}
		})
	}
}

func TestRequestChannelBindings(t *testing.T) {
	leaf := testCert(t, x509.ECDSAWithSHA256).Leaf
	withHolder := func(c *x509.Certificate) *http.Request {
		h := &ServerCertHolder{}
		if c != nil {
			h.Store(c)
		}
		r := httptest.NewRequest("GET", "/", nil)
		return onConn(r.WithContext(context.WithValue(r.Context(), ContextKeyServerCert, h)), 1)
	}

	if cbt, err := requestChannelBindings(httptest.NewRequest("GET", "/", nil), ChannelBindingOff); cbt != nil || err != nil {
		t.Errorf("Off: got (%v, %v), want (nil, nil)", cbt, err)
	}
	for _, mode := range []ChannelBindingMode{ChannelBindingWhenSupported, ChannelBindingRequired} {
		if _, err := requestChannelBindings(httptest.NewRequest("GET", "/", nil), mode); err == nil {
			t.Errorf("mode %d without a holder: expected an error", mode)
		}
		if _, err := requestChannelBindings(withHolder(nil), mode); err == nil {
			t.Errorf("mode %d with an empty holder: expected an error", mode)
		}
		want, _ := createChannelBindings(leaf)
		cbt, err := requestChannelBindings(withHolder(leaf), mode)
		if err != nil || !bytes.Equal(cbt, want) {
			t.Errorf("mode %d: got (%d bytes, %v), want the bindings for the recorded certificate", mode, len(cbt), err)
		}
	}
}

// With binding on but no recorded certificate, both middlewares must refuse
// the request without ever handing the token to SSPI.
func TestChannelBinding_FailsClosedWithoutCertificate(t *testing.T) {
	token := base64.StdEncoding.EncodeToString([]byte("token"))
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("next handler reached") })

	t.Run("Kerberos", func(t *testing.T) {
		kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: "alice@CORP"}, authDone: true}
		mw := testKerberosAuthn(kp, DefaultAuthErrorHandlers(), ServerAuthOptions{ChannelBinding: ChannelBindingRequired})
		// A configured connection that recorded no certificate: plain HTTP.
		req := onUnboundConn(httptest.NewRequest("GET", "/", nil))
		req.Header.Set(authorization, "Negotiate "+token)
		rr := httptest.NewRecorder()
		mw(next).ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized || kp.calls != 0 {
			t.Errorf("status = %d, provider calls = %d; want 401 and 0", rr.Code, kp.calls)
		}
	})
	t.Run("NTLM", func(t *testing.T) {
		np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{{username: `CORP\alice`, updateErrs: []error{sspi.SEC_E_OK}}}}
		mw := negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{ChannelBinding: ChannelBindingRequired})
		req := onUnboundConn(httptest.NewRequest("GET", "/", nil))
		req.Header.Set(authorization, "NTLM "+token)
		rr := httptest.NewRecorder()
		mw(next).ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized || np.index != 0 {
			t.Errorf("status = %d, contexts created = %d; want 401 and 0", rr.Code, np.index)
		}
	})
}

// The bindings and flags must reach the SSPI layer when binding is on, and
// must not when it is off.
func TestChannelBinding_PassedToProviders(t *testing.T) {
	leaf := testCert(t, x509.ECDSAWithSHA256).Leaf
	wantCBT, _ := createChannelBindings(leaf)
	token := base64.StdEncoding.EncodeToString([]byte("token"))
	newReq := func(scheme string) *http.Request {
		h := &ServerCertHolder{}
		h.Store(leaf)
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set(authorization, scheme+" "+token)
		return onConn(r.WithContext(context.WithValue(r.Context(), ContextKeyServerCert, h)), 1)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	base := uint32(sspi.ASC_REQ_CONNECTION | sspi.ASC_REQ_REPLAY_DETECT)

	tests := []struct {
		mode        ChannelBindingMode
		wantBound   bool
		wantFlags   uint32
		wantKrbFlag uint32
	}{
		{ChannelBindingOff, false, base, sspi.ASC_REQ_CONNECTION},
		{ChannelBindingWhenSupported, true, base | 0x10000000, base | 0x10000000},
		{ChannelBindingRequired, true, base, base},
	}
	for _, tt := range tests {
		kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: "alice@CORP"}, authDone: true}
		rr := httptest.NewRecorder()
		testKerberosAuthn(kp, DefaultAuthErrorHandlers(), ServerAuthOptions{ChannelBinding: tt.mode})(ok).ServeHTTP(rr, newReq("Negotiate"))
		if rr.Code != http.StatusOK {
			t.Errorf("Kerberos mode %d: status %d", tt.mode, rr.Code)
		}
		if tt.wantBound != bytes.Equal(kp.cbt, wantCBT) || (!tt.wantBound && kp.cbt != nil) {
			t.Errorf("Kerberos mode %d: provider got %d bytes of bindings", tt.mode, len(kp.cbt))
		}
		if kp.flags != tt.wantKrbFlag {
			t.Errorf("Kerberos mode %d: flags = %#x, want %#x", tt.mode, kp.flags, tt.wantKrbFlag)
		}
		if kp.context.releases != 1 {
			t.Errorf("Kerberos mode %d: context released %d times, want 1", tt.mode, kp.context.releases)
		}

		// With NTLM allowed, every context may settle on NTLM, so each keeps
		// replay detection even with binding off: under the NTLM scheme, and
		// under Negotiate, which can carry raw NTLM or NTLM inside SPNEGO.
		for _, scheme := range []string{ntlmScheme, negotiate} {
			nctx := &mockNtlmServerContext{username: `CORP\alice`, updateErrs: []error{sspi.SEC_E_OK}}
			np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{nctx}}
			rr = httptest.NewRecorder()
			negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{ChannelBinding: tt.mode})(ok).ServeHTTP(rr, newReq(scheme))
			if rr.Code != http.StatusOK {
				t.Errorf("KerberosOrNTLM, %s scheme, mode %d: status %d", scheme, tt.mode, rr.Code)
			}
			if tt.wantBound != bytes.Equal(nctx.cbt, wantCBT) || (!tt.wantBound && nctx.cbt != nil) {
				t.Errorf("KerberosOrNTLM, %s scheme, mode %d: context got %d bytes of bindings", scheme, tt.mode, len(nctx.cbt))
			}
			if np.flags != tt.wantFlags {
				t.Errorf("KerberosOrNTLM, %s scheme, mode %d: flags = %#x, want %#x", scheme, tt.mode, np.flags, tt.wantFlags)
			}
		}
	}
}

// ntlmSchemeProvider is the client's CBT-capable NTLM provider, sending its
// tokens under the "NTLM" scheme the server's NTLM middleware listens for.
type ntlmSchemeProvider struct{ *ntlmWithCBTProvider }

func (ntlmSchemeProvider) Scheme() string { return ntlmScheme }

// End to end against real SSPI: a real NTLM handshake for the current user,
// over real TLS, through the NTLM middleware. The client binds to whichever
// certificate the test puts in its capture, so the server's enforcement can be
// observed directly.
func TestChannelBinding_RealNTLMOverTLS(t *testing.T) {
	serverCreds, err := sspi.AcquireCredentials("", "Negotiate", sspi.SECPKG_CRED_INBOUND, nil)
	if err != nil {
		t.Skipf("cannot acquire server credentials: %v", err)
	}
	defer serverCreds.Release()
	clientCreds, err := ntlm.AcquireCurrentUserCredentials()
	if err != nil {
		t.Skipf("cannot acquire client credentials: %v", err)
	}
	defer clientCreds.Release()

	serverCert := testCert(t, x509.ECDSAWithSHA256)
	otherCert := testCert(t, x509.ECDSAWithSHA256)

	// run performs one authenticated GET and reports the status and the user
	// the server saw. clientBinds is the certificate the client binds to; nil
	// means the client sends no binding at all.
	run := func(t *testing.T, mode ChannelBindingMode, capture bool, clientBinds *x509.Certificate) (int, string) {
		t.Helper()
		var user atomic.Value
		user.Store("")
		mw := negotiateAuthn(serverCreds, &defaultContextProvider{}, cache.New(time.Minute, time.Minute), KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{ChannelBinding: mode})
		url, tr := bindingServer(t, serverCert, true, capture, mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, _ := r.Context().Value(ContextKeyUsername).(string)
			user.Store(u)
		})))

		certs := &certCapture{}
		certs.store(clientBinds)
		ct := &ClientTransport{
			base:     tr,
			provider: ntlmSchemeProvider{&ntlmWithCBTProvider{creds: clientCreds, capture: certs}},
			target:   "test",
		}
		resp, err := (&http.Client{Transport: ct}).Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, user.Load().(string)
	}

	// Baseline: if a plain NTLM loopback does not work here, nothing below can.
	if status, user := run(t, ChannelBindingOff, false, nil); status != http.StatusOK || user == "" {
		t.Skipf("NTLM loopback is not available here (status %d, user %q)", status, user)
	}

	tests := []struct {
		name        string
		mode        ChannelBindingMode
		capture     bool
		clientBinds *x509.Certificate
		wantOK      bool
	}{
		{"Off_ClientBindsCorrectly", ChannelBindingOff, true, serverCert.Leaf, true},
		{"Off_ClientBindsToOtherCert", ChannelBindingOff, true, otherCert.Leaf, true},
		{"Required_CorrectBinding", ChannelBindingRequired, true, serverCert.Leaf, true},
		{"Required_WrongBinding", ChannelBindingRequired, true, otherCert.Leaf, false},
		{"Required_NoBinding", ChannelBindingRequired, true, nil, false},
		{"Required_ServerPreparedWithoutBinding", ChannelBindingRequired, false, serverCert.Leaf, false},
		{"WhenSupported_CorrectBinding", ChannelBindingWhenSupported, true, serverCert.Leaf, true},
		{"WhenSupported_WrongBinding", ChannelBindingWhenSupported, true, otherCert.Leaf, false},
		// The Windows NTLM client supports channel binding, so sending none is
		// not the "legacy client" case that this mode lets through.
		{"WhenSupported_NoBindingFromCapableClient", ChannelBindingWhenSupported, true, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, user := run(t, tt.mode, tt.capture, tt.clientBinds)
			if tt.wantOK {
				if status != http.StatusOK || user == "" {
					t.Errorf("status = %d, user = %q; want 200 and a user", status, user)
				}
				return
			}
			// A server prepared without certificate capture is a
			// configuration mistake (500); everything else is a refused login.
			want := http.StatusUnauthorized
			if !tt.capture {
				want = http.StatusInternalServerError
			}
			if status != want || user != "" {
				t.Errorf("status = %d, user = %q; want %d and no user", status, user, want)
			}
		})
	}
}
