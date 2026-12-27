// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

// mockKerberosServerContext implements serverContext
type mockKerberosServerContext struct {
	username string
	err      error
	releases int
}

func (m *mockKerberosServerContext) Release() error {
	if m != nil {
		m.releases++
	}
	return nil
}

func (m *mockKerberosServerContext) GetUsername() (string, error) {
	return m.username, m.err
}

// mockKerberosProvider implements contextProvider. Every context it starts
// answers each token with authDone, out and err; context supplies the
// identity and counts releases.
type mockKerberosProvider struct {
	context  *mockKerberosServerContext
	authDone bool
	out      []byte
	err      error
	pkg      string // package reported on completion; "" means Kerberos
	calls    int
	cbt      []byte // channel bindings of the most recent token
	flags    uint32 // flags of the most recent context
}

func (m *mockKerberosProvider) NewServerContext(creds *sspi.Credentials, flags uint32) serverContext {
	m.calls++
	m.flags = flags
	c := m.context
	if c == nil {
		c = &mockKerberosServerContext{}
	}
	return &mockKerberosStepContext{p: m, c: c}
}

type mockKerberosStepContext struct {
	p *mockKerberosProvider
	c *mockKerberosServerContext
}

func (s *mockKerberosStepContext) Update(token, cbt []byte) (bool, []byte, error) {
	s.p.cbt = cbt
	return s.p.authDone, s.p.out, s.p.err
}
func (s *mockKerberosStepContext) GetUsername() (string, error) { return s.c.GetUsername() }
func (s *mockKerberosStepContext) Release() error               { return s.c.Release() }
func (s *mockKerberosStepContext) PackageName() (string, error) {
	if s.p.pkg == "" {
		return kerberosPackage, nil
	}
	return s.p.pkg, nil
}

// withIdentity records a whole identity - username and domain - in ctx, as
// authentication or gwim.SetIdentity does.
func withIdentity(ctx context.Context, username, domain string) context.Context {
	ctx = context.WithValue(ctx, ContextKeyUsername, username)
	return context.WithValue(ctx, ContextKeyUserDomain, domain)
}

// testKerberosAuthn builds the Kerberos middleware around kp with a fresh
// session cache, accepting only Kerberos.
func testKerberosAuthn(kp contextProvider, h AuthErrorHandlers, o ServerAuthOptions) func(http.Handler) http.Handler {
	return negotiateAuthn(nil, kp, cache.New(time.Minute, 2*time.Minute), KerberosOnly, h, o)
}

func TestKerberosAuthn(t *testing.T) {
	tests := []struct {
		name           string
		setupContext   func(r *http.Request) *http.Request
		authHeader     string
		mockProvider   *mockKerberosProvider
		expectedStatus int
		expectedUser   string
		expectWWWAuth  bool
	}{
		{
			name:       "Success",
			authHeader: "Negotiate " + base64.StdEncoding.EncodeToString([]byte("valid-token")),
			mockProvider: &mockKerberosProvider{
				context:  &mockKerberosServerContext{username: "TESTUSER@EXAMPLE.COM"},
				authDone: true,
			},
			expectedStatus: http.StatusOK,
			expectedUser:   "testuser",
		},
		{
			name: "SkipIfAlreadyAuthenticated",
			setupContext: func(r *http.Request) *http.Request {
				ctx := context.WithValue(r.Context(), ContextKeyUsername, "existinguser")
				ctx = context.WithValue(ctx, ContextKeyUserDomain, "corp")
				return r.WithContext(ctx)
			},
			expectedStatus: http.StatusOK,
			expectedUser:   "existinguser",
		},
		{
			name: "EmptyUsernameDoesNotBypass",
			setupContext: func(r *http.Request) *http.Request {
				ctx := context.WithValue(r.Context(), ContextKeyUsername, "")
				return r.WithContext(ctx)
			},
			expectedStatus: http.StatusUnauthorized,
			expectWWWAuth:  true,
		},
		{
			name:           "MissingAuthHeader",
			authHeader:     "",
			expectedStatus: http.StatusUnauthorized,
			expectWWWAuth:  true,
		},
		{
			name:           "WrongAuthType",
			authHeader:     "Basic dGVzdDp0ZXN0",
			expectedStatus: http.StatusUnauthorized,
			expectWWWAuth:  true,
		},
		{
			name:           "InvalidBase64Token",
			authHeader:     "Negotiate invalid-base64-!!!",
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:       "AuthenticationError",
			authHeader: "Negotiate " + base64.StdEncoding.EncodeToString([]byte("token")),
			mockProvider: &mockKerberosProvider{
				err: fmt.Errorf("sspi error"),
			},
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:       "AuthenticationIncomplete",
			authHeader: "Negotiate " + base64.StdEncoding.EncodeToString([]byte("token")),
			mockProvider: &mockKerberosProvider{
				authDone: false,
			},
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:       "IdentityError",
			authHeader: "Negotiate " + base64.StdEncoding.EncodeToString([]byte("token")),
			mockProvider: &mockKerberosProvider{
				context:  &mockKerberosServerContext{err: fmt.Errorf("identity error")},
				authDone: true,
			},
			expectedStatus: http.StatusInternalServerError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := testKerberosAuthn(tt.mockProvider, DefaultAuthErrorHandlers(), ServerAuthOptions{})
			nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				username, _ := r.Context().Value(ContextKeyUsername).(string)
				if username != tt.expectedUser {
					t.Errorf("Expected username %q, got %q", tt.expectedUser, username)
				}
				w.WriteHeader(http.StatusOK)
			})

			req := onConn(httptest.NewRequest("GET", "http://example.com/foo", nil), 1)
			if tt.setupContext != nil {
				req = tt.setupContext(req)
			}
			if tt.authHeader != "" {
				req.Header.Set(authorization, tt.authHeader)
			}

			rr := httptest.NewRecorder()
			handler(nextHandler).ServeHTTP(rr, req)

			if rr.Code != tt.expectedStatus {
				t.Errorf("Expected status code %d, got %d", tt.expectedStatus, rr.Code)
			}

			if tt.expectWWWAuth {
				if rr.Header().Get(wwwAuthenticate) != negotiate {
					t.Errorf("Expected %s header %q, got %q", wwwAuthenticate, negotiate, rr.Header().Get(wwwAuthenticate))
				}
			}
		})
	}
}

func TestKerberosAuthn_CustomHandlers(t *testing.T) {
	var capturedErr error

	opts := AuthErrorHandlers{
		OnGeneralError: func(w http.ResponseWriter, r *http.Request, err error) {
			capturedErr = err
			w.WriteHeader(http.StatusTeapot)
		},
	}
	opts.ApplyGeneralError()

	t.Run("OnGeneralError_Catchall", func(t *testing.T) {
		handler := testKerberosAuthn(nil, opts, ServerAuthOptions{})
		req := onConn(httptest.NewRequest("GET", "http://example.com/foo", nil), 1)
		rr := httptest.NewRecorder()

		handler(nil).ServeHTTP(rr, req)

		if rr.Code != http.StatusTeapot {
			t.Errorf("Expected status %d, got %d", http.StatusTeapot, rr.Code)
		}
		if capturedErr == nil {
			t.Error("Expected error to be captured by custom handler")
		}
	})

	t.Run("SpecificHandlerTakesPrecedence", func(t *testing.T) {
		optsWithSpecific := opts
		optsWithSpecific.OnInvalidToken = func(w http.ResponseWriter, r *http.Request, err error) {
			w.WriteHeader(http.StatusConflict)
		}
		optsWithSpecific.ApplyGeneralError()

		handler := testKerberosAuthn(nil, optsWithSpecific, ServerAuthOptions{})
		req := onConn(httptest.NewRequest("GET", "http://example.com/foo", nil), 1)
		req.Header.Set(authorization, "Negotiate invalid-base64-!!!")
		rr := httptest.NewRecorder()

		handler(nil).ServeHTTP(rr, req)

		if rr.Code != http.StatusConflict {
			t.Errorf("Expected status %d (specific handler), got %d", http.StatusConflict, rr.Code)
		}
	})
}
