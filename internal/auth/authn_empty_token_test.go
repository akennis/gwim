// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

// A header whose token decodes to zero bytes must be answered with 400 and
// must never reach SSPI.
func TestEmptyToken_RejectedBeforeSSPI(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("next handler reached") })

	ntlmHeaders := []string{
		"NTLM \u00a0",       // no-break space: survives net/http, removed by TrimSpace
		"NTLM \u0085",       // next line
		"NTLM  ",            // only reachable when the handler is called directly
		"NTLM \t",           //
		"NTLM \u00a0\u00a0", //
	}
	for _, h := range ntlmHeaders {
		t.Run(fmt.Sprintf("NTLM %q", strings.TrimPrefix(h, "NTLM ")), func(t *testing.T) {
			np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{{username: `CORP\alice`, updateErrs: []error{sspi.SEC_E_OK}}}}
			mw := negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{})
			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set(authorization, h)
			req = onConn(req, 7)
			rr := httptest.NewRecorder()
			mw(next).ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", rr.Code)
			}
			if np.index != 0 {
				t.Errorf("SSPI context created %d times, want 0", np.index)
			}
		})
	}

	t.Run("Kerberos", func(t *testing.T) {
		kp := &mockKerberosProvider{context: &mockKerberosServerContext{username: "alice@CORP"}, authDone: true}
		mw := testKerberosAuthn(kp, DefaultAuthErrorHandlers(), ServerAuthOptions{})
		req := onConn(httptest.NewRequest("GET", "/", nil), 7)
		req.Header.Set(authorization, "Negotiate ") // only reachable by a direct call
		rr := httptest.NewRecorder()
		mw(next).ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest || kp.calls != 0 {
			t.Errorf("status = %d, provider calls = %d; want 400 and 0", rr.Code, kp.calls)
		}
	})
}

// The original trigger, sent over a real connection: the server must answer
// 400 rather than panic and drop the connection.
func TestEmptyToken_OverRealConnection(t *testing.T) {
	np := &mockNtlmProvider{contexts: []*mockNtlmServerContext{{username: `CORP\alice`, updateErrs: []error{sspi.SEC_E_OK}}}}
	mw := negotiateAuthn(nil, np, cache.New(time.Minute, time.Minute), KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{})
	srv := httptest.NewUnstartedServer(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler reached")
	})))
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, ContextKeyConnID, uint64(1))
	}
	srv.StartTLS()
	defer srv.Close()

	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nAuthorization: NTLM \xc2\xa0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no response (the handler panicked?): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}
