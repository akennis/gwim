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
	"slices"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

// mockNtlmServerContext implements serverContext for an NTLM handshake.
// Each Update answers with the next of updateErrs, read as the SSPI status:
// SEC_E_OK completes the handshake, SEC_I_CONTINUE_NEEDED continues it,
// anything else fails it.
type mockNtlmServerContext struct {
	username      string
	updateErrs    []error
	noChallenge   bool // continue without a CHALLENGE, as SSPI never should
	updateIndex   int
	releaseCalled bool
	releases      int
	cbt           []byte // channel bindings of the most recent Update
}

func (m *mockNtlmServerContext) Update(_, cbt []byte) (bool, []byte, error) {
	m.cbt = cbt
	if m.updateIndex >= len(m.updateErrs) {
		return false, nil, fmt.Errorf("too many Update calls")
	}
	err := m.updateErrs[m.updateIndex]
	m.updateIndex++
	switch err {
	case sspi.SEC_E_OK:
		return true, nil, nil
	case sspi.SEC_I_CONTINUE_NEEDED:
		if m.noChallenge {
			return false, nil, nil
		}
		// Real NTLM always answers a NEGOTIATE with a CHALLENGE message.
		return false, []byte(fakeNtlmChallenge), nil
	}
	return false, nil, err
}

func (m *mockNtlmServerContext) PackageName() (string, error) { return ntlmPackage, nil }

// fakeNtlmChallenge stands in for the CHALLENGE message a continuing NTLM
// leg produces; the mocks only report its length.
const fakeNtlmChallenge = "NTLMSSP\x00\x02"

func (m *mockNtlmServerContext) Release() error {
	m.releaseCalled = true
	m.releases++
	return nil
}

func (m *mockNtlmServerContext) GetUsername() (string, error) {
	if m.username == "" {
		return "", fmt.Errorf("no username")
	}
	return m.username, nil
}

// mockNtlmProvider implements contextProvider
type mockNtlmProvider struct {
	contexts []*mockNtlmServerContext
	index    int
	flags    uint32 // flags of the most recent NewServerContext call
}

func (m *mockNtlmProvider) NewServerContext(creds *sspi.Credentials, flags uint32) serverContext {
	m.flags = flags
	if m.index >= len(m.contexts) {
		return nil
	}
	ctx := m.contexts[m.index]
	m.index++
	return ctx
}

func TestNtlmAuthn(t *testing.T) {
	tests := []struct {
		name           string
		setupContext   func(r *http.Request) *http.Request
		authHeader     string
		mockProvider   *mockNtlmProvider
		expectedStatus int
		expectedUser   string
		expectWWWAuth  bool
		connID         uint64
	}{
		{
			name:       "Success_OneStep",
			authHeader: "NTLM " + base64.StdEncoding.EncodeToString([]byte("token")),
			mockProvider: &mockNtlmProvider{
				contexts: []*mockNtlmServerContext{
					{username: "DOMAIN\\testuser", updateErrs: []error{sspi.SEC_E_OK}},
				},
			},
			expectedStatus: http.StatusOK,
			expectedUser:   "testuser",
			connID:         123,
		},
		{
			name:       "Success_TwoStep",
			authHeader: "NTLM " + base64.StdEncoding.EncodeToString([]byte("token")),
			mockProvider: &mockNtlmProvider{
				contexts: []*mockNtlmServerContext{
					{
						username:   "testuser@DOMAIN",
						updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED, sspi.SEC_E_OK},
					},
				},
			},
			expectedStatus: http.StatusOK,
			expectedUser:   "testuser",
			connID:         456,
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
			name:           "InvalidBase64Token",
			authHeader:     "NTLM invalid-base64-!!!",
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:       "AuthenticationError",
			authHeader: "NTLM " + base64.StdEncoding.EncodeToString([]byte("token")),
			mockProvider: &mockNtlmProvider{
				contexts: []*mockNtlmServerContext{
					{updateErrs: []error{fmt.Errorf("sspi error")}},
				},
			},
			expectedStatus: http.StatusUnauthorized,
			connID:         789,
		},
		{
			name:       "MissingConnID",
			authHeader: "NTLM " + base64.StdEncoding.EncodeToString([]byte("token")),
			mockProvider: &mockNtlmProvider{
				contexts: []*mockNtlmServerContext{
					{updateErrs: []error{sspi.SEC_I_CONTINUE_NEEDED}},
				},
			},
			// Refused before SSPI: the server was not prepared by
			// ConfigureServer.
			expectedStatus: http.StatusInternalServerError,
			connID:         0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authCache := cache.New(1*time.Minute, 2*time.Minute)
			handler := negotiateAuthn(nil, tt.mockProvider, authCache, KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{})
			nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				username, _ := r.Context().Value(ContextKeyUsername).(string)
				if username != tt.expectedUser {
					t.Errorf("Expected username %q, got %q", tt.expectedUser, username)
				}
				w.WriteHeader(http.StatusOK)
			})

			req := overTLS(httptest.NewRequest("GET", "https://example.com/foo", nil))
			if tt.setupContext != nil {
				req = tt.setupContext(req)
			}
			if tt.connID != 0 || tt.name != "MissingConnID" {
				req = onConn(req, max(tt.connID, 1))
			}
			if tt.authHeader != "" {
				req.Header.Set(authorization, tt.authHeader)
			}

			rr := httptest.NewRecorder()

			if tt.name == "Success_TwoStep" {
				// Step 1
				handler(nextHandler).ServeHTTP(rr, req)
				if rr.Code != http.StatusUnauthorized {
					t.Fatalf("Step 1: expected 401, got %d", rr.Code)
				}

				// Step 2
				rr = httptest.NewRecorder()
				req.Header.Set(authorization, "NTLM "+base64.StdEncoding.EncodeToString([]byte("token2")))
				handler(nextHandler).ServeHTTP(rr, req)
			} else {
				handler(nextHandler).ServeHTTP(rr, req)
			}

			if rr.Code != tt.expectedStatus {
				t.Errorf("Expected status code %d, got %d", tt.expectedStatus, rr.Code)
			}

			if tt.expectWWWAuth {
				// Kerberos is offered first; NTLM is the fallback.
				if got := rr.Header().Values(wwwAuthenticate); !slices.Equal(got, []string{negotiate, ntlmScheme}) {
					t.Errorf("Expected %s headers %q, got %q", wwwAuthenticate, []string{negotiate, ntlmScheme}, got)
				}
			}
		})
	}
}

func TestNtlmAuthn_CustomHandlers(t *testing.T) {
	opts := AuthErrorHandlers{
		OnGeneralError: func(w http.ResponseWriter, r *http.Request, err error) {
			w.WriteHeader(http.StatusTeapot)
		},
	}
	opts.ApplyGeneralError()

	t.Run("OnGeneralError_Catchall", func(t *testing.T) {
		authCache := cache.New(1*time.Minute, 2*time.Minute)
		handler := negotiateAuthn(nil, nil, authCache, KerberosOrNTLM, opts, ServerAuthOptions{})
		req := onConn(httptest.NewRequest("GET", "http://example.com/foo", nil), 1)
		rr := httptest.NewRecorder()

		handler(nil).ServeHTTP(rr, req)

		if rr.Code != http.StatusTeapot {
			t.Errorf("Expected status %d, got %d", http.StatusTeapot, rr.Code)
		}
	})
}

func TestNtlmAuthn_CacheEviction(t *testing.T) {
	// The cache's janitor releases the context from its own goroutine, so the
	// context used here keeps its bookkeeping in atomics.
	mockCtx := &lockedNtlmContext{}
	authCache := cache.New(1*time.Millisecond, 1*time.Millisecond)

	// Setup eviction callback
	negotiateAuthn(nil, &fixedNtlmProvider{ctx: mockCtx}, authCache, KerberosOrNTLM, DefaultAuthErrorHandlers(), ServerAuthOptions{})

	authCache.Set(handshakeSessionID(123), &handshakeSession{ctx: mockCtx, scheme: ntlmScheme}, cache.DefaultExpiration)

	// Wait for eviction
	deadline := time.Now().Add(2 * time.Second)
	for mockCtx.releases.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	if n := mockCtx.releases.Load(); n != 1 {
		t.Errorf("Expected SSPI context to be released once upon cache eviction, got %d", n)
	}
}
