// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// The mechanism names /whoami reports.
const (
	mechKerberos = "Kerberos"
	mechNTLM     = "NTLM"
	mechNone     = "none"
	mechUnknown  = "unknown"
)

var (
	oidSPNEGO  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}
	oidKRB5    = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}
	oidMSKRB5  = asn1.ObjectIdentifier{1, 2, 840, 48018, 1, 2, 2}
	oidNTLMSSP = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}

	ntlmSignature = []byte("NTLMSSP\x00")
)

// negTokenInit is the client's first SPNEGO token (RFC 4178).
type negTokenInit struct {
	MechTypes   []asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	ReqFlags    asn1.BitString          `asn1:"explicit,optional,tag:1"`
	MechToken   []byte                  `asn1:"explicit,optional,tag:2"`
	MechListMIC []byte                  `asn1:"explicit,optional,tag:3"`
}

// negTokenResp carries every later SPNEGO token.
type negTokenResp struct {
	NegState      asn1.Enumerated       `asn1:"explicit,optional,tag:0"`
	SupportedMech asn1.ObjectIdentifier `asn1:"explicit,optional,tag:1"`
	ResponseToken []byte                `asn1:"explicit,optional,tag:2"`
	MechListMIC   []byte                `asn1:"explicit,optional,tag:3"`
}

// tokenMechanism names the mechanism of a Negotiate token as the server
// received it: Kerberos, NTLM, or unknown. It looks inside SPNEGO at the
// mechanism token itself, which is what SSPI acts on, and falls back to the
// mechanism the token names only when it carries none.
//
// gwim already refuses a login that did not end in Kerberos when NTLM is off.
// This is the independent check: a browser test asserts it, so a server that
// one day accepted NTLM by mistake could not pass as Kerberos.
func tokenMechanism(token []byte) string {
	if bytes.HasPrefix(token, ntlmSignature) {
		return mechNTLM
	}
	var outer asn1.RawValue
	if rest, err := asn1.Unmarshal(token, &outer); err != nil || len(rest) != 0 {
		return mechUnknown
	}
	switch {
	case outer.Class == asn1.ClassApplication && outer.Tag == 0 && outer.IsCompound:
		// A GSS-API initial token: the mechanism's OID, then its own token.
		var oid asn1.ObjectIdentifier
		inner, err := asn1.Unmarshal(outer.Bytes, &oid)
		if err != nil {
			return mechUnknown
		}
		if oid.Equal(oidSPNEGO) {
			return negTokenInitMechanism(inner)
		}
		return oidMechanism(oid)
	case outer.Class == asn1.ClassContextSpecific && outer.Tag == 1 && outer.IsCompound:
		var resp negTokenResp
		if rest, err := asn1.Unmarshal(outer.Bytes, &resp); err != nil || len(rest) != 0 {
			return mechUnknown
		}
		if len(resp.ResponseToken) > 0 {
			return tokenMechanism(resp.ResponseToken)
		}
		return oidMechanism(resp.SupportedMech)
	}
	return mechUnknown
}

func negTokenInitMechanism(b []byte) string {
	var wrapper asn1.RawValue
	if rest, err := asn1.Unmarshal(b, &wrapper); err != nil || len(rest) != 0 ||
		wrapper.Class != asn1.ClassContextSpecific || wrapper.Tag != 0 {
		return mechUnknown
	}
	var init negTokenInit
	if rest, err := asn1.Unmarshal(wrapper.Bytes, &init); err != nil || len(rest) != 0 {
		return mechUnknown
	}
	if len(init.MechToken) > 0 {
		return tokenMechanism(init.MechToken)
	}
	if len(init.MechTypes) > 0 {
		return oidMechanism(init.MechTypes[0])
	}
	return mechUnknown
}

func oidMechanism(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(oidKRB5), oid.Equal(oidMSKRB5):
		return mechKerberos
	case oid.Equal(oidNTLMSSP):
		return mechNTLM
	}
	return mechUnknown
}

// requestToken returns the scheme and token of the request's Authorization
// header, when it carries a Negotiate or NTLM token.
func requestToken(r *http.Request) (scheme string, token []byte, ok bool) {
	scheme, encoded, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Negotiate") && !strings.EqualFold(scheme, "NTLM") {
		return "", nil, false
	}
	token, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return scheme, nil, true
	}
	return scheme, token, true
}

// requestMechanism names the mechanism of the request's Authorization header,
// or "none" when it carries no Negotiate or NTLM token.
func requestMechanism(r *http.Request) string {
	_, token, ok := requestToken(r)
	if !ok {
		return mechNone
	}
	if token == nil {
		return mechUnknown
	}
	return tokenMechanism(token)
}

// observed is what the server received in a request's Authorization header.
type observed struct {
	mechanism string
	token     []byte // nil when the request carried none
}

type observedKey struct{}

// observeTokens notes the token each request carries before gwim sees it,
// for /whoami and the error pages to report, and logs its mechanism. It goes
// outside the gwim middleware, whose requests derive from this one's context.
//
// With logTokens it also logs every token in full, the server's replies
// included: the way to capture real browser tokens as test fixtures. Lab
// only: a token is a credential for as long as it is valid.
func observeTokens(next http.Handler, logTokens bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o := observed{mechanism: requestMechanism(r)}
		if scheme, token, ok := requestToken(r); ok {
			o.token = token
			fmt.Fprintf(os.Stderr, "TestServer: %s %s %s from %s: %s token, %s, %d bytes\n",
				r.Proto, r.Method, r.URL.Path, r.RemoteAddr, scheme, o.mechanism, len(token))
			if logTokens {
				fmt.Fprintf(os.Stderr, "TestServer: client token %s %s\n", scheme, base64.StdEncoding.EncodeToString(token))
			}
		}
		if logTokens {
			w = &replyLogger{ResponseWriter: w}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), observedKey{}, o)))
	})
}

func requestObserved(r *http.Request) observed {
	if o, ok := r.Context().Value(observedKey{}).(observed); ok {
		return o
	}
	return observed{mechanism: mechNone}
}

func recordedMechanism(r *http.Request) string { return requestObserved(r).mechanism }

// replyLogger logs the token in each WWW-Authenticate header the server sends.
type replyLogger struct {
	http.ResponseWriter
	logged bool
}

func (l *replyLogger) WriteHeader(status int) {
	if !l.logged {
		l.logged = true
		for _, v := range l.Header().Values("WWW-Authenticate") {
			if scheme, token, ok := strings.Cut(v, " "); ok {
				fmt.Fprintf(os.Stderr, "TestServer: server token %d %s %s\n", status, scheme, token)
			}
		}
	}
	l.ResponseWriter.WriteHeader(status)
}

func (l *replyLogger) Write(b []byte) (int, error) {
	if !l.logged {
		l.WriteHeader(http.StatusOK)
	}
	return l.ResponseWriter.Write(b)
}
