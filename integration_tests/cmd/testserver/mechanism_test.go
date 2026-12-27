// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// gssToken frames body as a GSS-API initial context token for mech.
func gssToken(t *testing.T, mech asn1.ObjectIdentifier, body []byte) []byte {
	inner := append(mustMarshal(t, mech), body...)
	return mustMarshal(t, asn1.RawValue{Class: asn1.ClassApplication, Tag: 0, IsCompound: true, Bytes: inner})
}

func spnegoInit(t *testing.T, mechs []asn1.ObjectIdentifier, mechToken []byte) []byte {
	init := mustMarshal(t, negTokenInit{MechTypes: mechs, MechToken: mechToken})
	wrapped := mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: init})
	return gssToken(t, oidSPNEGO, wrapped)
}

func spnegoResp(t *testing.T, responseToken []byte) []byte {
	resp := mustMarshal(t, negTokenResp{ResponseToken: responseToken})
	return mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: resp})
}

func TestTokenMechanism(t *testing.T) {
	// 0x01 0x00 is the KRB_AP_REQ token ID; what follows does not matter here.
	apReq := gssToken(t, oidKRB5, []byte{0x01, 0x00, 0x6e, 0x00})
	ntlm := append([]byte("NTLMSSP\x00"), 1, 0, 0, 0)
	windowsMechs := []asn1.ObjectIdentifier{oidMSKRB5, oidKRB5, oidNTLMSSP}

	tests := []struct {
		name  string
		token []byte
		want  string
	}{
		{"SPNEGO carrying a Kerberos AP-REQ", spnegoInit(t, windowsMechs, apReq), mechKerberos},
		{"SPNEGO carrying NTLM", spnegoInit(t, []asn1.ObjectIdentifier{oidNTLMSSP}, ntlm), mechNTLM},
		// The token carried decides, not the list of mechanisms offered.
		{"SPNEGO listing Kerberos but carrying NTLM", spnegoInit(t, windowsMechs, ntlm), mechNTLM},
		{"SPNEGO with no mechanism token", spnegoInit(t, []asn1.ObjectIdentifier{oidKRB5}, nil), mechKerberos},
		{"raw Kerberos", apReq, mechKerberos},
		{"raw NTLM", ntlm, mechNTLM},
		{"SPNEGO response carrying NTLM", spnegoResp(t, ntlm), mechNTLM},
		{"SPNEGO response carrying Kerberos", spnegoResp(t, apReq), mechKerberos},
		{"unknown mechanism", gssToken(t, asn1.ObjectIdentifier{1, 2, 3}, nil), mechUnknown},
		{"not ASN.1", []byte("hello"), mechUnknown},
		{"trailing data", append(apReq, 0), mechUnknown},
		{"empty", nil, mechUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tokenMechanism(tt.token); got != tt.want {
				t.Errorf("tokenMechanism = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRequestMechanism(t *testing.T) {
	apReq := gssToken(t, oidKRB5, []byte{0x01, 0x00})
	tests := []struct {
		header string
		want   string
	}{
		{"", mechNone},
		{"Basic YWxpY2U6eA==", mechNone},
		{"Negotiate " + base64.StdEncoding.EncodeToString(spnegoInit(t, nil, apReq)), mechKerberos},
		{"negotiate " + base64.StdEncoding.EncodeToString([]byte("NTLMSSP\x00")), mechNTLM},
		{"Negotiate !!!", mechUnknown},
		{"NTLM " + base64.StdEncoding.EncodeToString([]byte("NTLMSSP\x00")), mechNTLM},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		if tt.header != "" {
			r.Header.Set("Authorization", tt.header)
		}
		if got := requestMechanism(r); got != tt.want {
			t.Errorf("requestMechanism(%q) = %q, want %q", tt.header, got, tt.want)
		}
	}
}

func TestObserveTokens(t *testing.T) {
	apReq := gssToken(t, oidKRB5, []byte{0x01, 0x00})
	var seen observed
	handler := observeTokens(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = requestObserved(r)
		w.Header().Set("WWW-Authenticate", "Negotiate oRQwEqADCgEAoQsGCSqGSIb3EgECAg==")
		w.WriteHeader(http.StatusOK)
	}), true)

	r := httptest.NewRequest("GET", "/whoami", nil)
	r.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(apReq))
	handler.ServeHTTP(httptest.NewRecorder(), r)
	if seen.mechanism != mechKerberos || !bytes.Equal(seen.token, apReq) {
		t.Errorf("observed %q with token %x, want Kerberos with %x", seen.mechanism, seen.token, apReq)
	}

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/whoami", nil))
	if seen.mechanism != mechNone || seen.token != nil {
		t.Errorf("observed %q with token %x for a request with no token, want none", seen.mechanism, seen.token)
	}
}
