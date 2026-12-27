// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bufio"
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// edgeToken is one line of testdata/edge-tokens.txt: a token a real Edge, or
// the server answering it, sent in the Azure lab.
type edgeToken struct {
	want, from, kind string
	token            []byte
}

func loadEdgeTokens(t *testing.T) []edgeToken {
	t.Helper()
	f, err := os.Open("testdata/edge-tokens.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var tokens []edgeToken
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 {
			t.Fatalf("malformed fixture line: %.60s", line)
		}
		raw, err := base64.StdEncoding.DecodeString(fields[3])
		if err != nil {
			t.Fatalf("%s: %v", fields[2], err)
		}
		tokens = append(tokens, edgeToken{want: fields[0], from: fields[1], kind: fields[2], token: raw})
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return tokens
}

// TestRealEdgeTokens classifies tokens captured from Edge and from the server
// in the lab. The synthetic tokens in mechanism_test.go come from this
// package's own encoder; these show that the decoder reads what Windows
// actually sends.
func TestRealEdgeTokens(t *testing.T) {
	tokens := loadEdgeTokens(t)
	kinds := map[string]bool{}
	for _, tok := range tokens {
		kinds[tok.kind] = true
		t.Run(tok.kind, func(t *testing.T) {
			if got := tokenMechanism(tok.token); got != tok.want {
				t.Errorf("tokenMechanism = %q, want %q", got, tok.want)
			}
			checkLayout(t, tok)
		})
	}
	for _, kind := range []string{"kerberos-init", "kerberos-reply", "ntlm-raw-negotiate"} {
		if !kinds[kind] {
			t.Errorf("testdata/edge-tokens.txt has no %s token", kind)
		}
	}
}

// checkLayout decodes a captured token by its expected layout, independently
// of tokenMechanism, so that a decoder mistake cannot pass by luck.
func checkLayout(t *testing.T, tok edgeToken) {
	t.Helper()
	switch tok.kind {
	case "kerberos-init", "ntlm-init":
		init := decodeNegTokenInit(t, tok.token)
		if len(init.MechTypes) == 0 {
			t.Fatal("NegTokenInit lists no mechanisms")
		}
		t.Logf("mechanisms offered: %v", init.MechTypes)
		if tok.kind == "kerberos-init" {
			if !init.MechTypes[0].Equal(oidMSKRB5) && !init.MechTypes[0].Equal(oidKRB5) {
				t.Errorf("first mechanism offered is %v, want Kerberos", init.MechTypes[0])
			}
			checkKerberosToken(t, init.MechToken, 0x0100) // KRB_AP_REQ
		} else {
			checkNTLMMessage(t, init.MechToken, 1) // NEGOTIATE
		}
	case "kerberos-reply", "ntlm-challenge", "ntlm-continuation":
		resp := decodeNegTokenResp(t, tok.token)
		switch tok.kind {
		case "kerberos-reply":
			if resp.NegState != 0 {
				t.Errorf("negState %d, want 0 (accept-completed)", resp.NegState)
			}
			checkKerberosToken(t, resp.ResponseToken, 0x0200) // KRB_AP_REP
		case "ntlm-challenge":
			checkNTLMMessage(t, resp.ResponseToken, 2) // CHALLENGE
		case "ntlm-continuation":
			checkNTLMMessage(t, resp.ResponseToken, 3) // AUTHENTICATE
		}
	case "ntlm-raw-negotiate":
		checkNTLMMessage(t, tok.token, 1) // NEGOTIATE, unwrapped
	default:
		t.Fatalf("unknown fixture kind %q", tok.kind)
	}
}

func decodeNegTokenInit(t *testing.T, token []byte) negTokenInit {
	t.Helper()
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(token, &outer); err != nil || outer.Class != asn1.ClassApplication || outer.Tag != 0 {
		t.Fatalf("not a GSS-API initial token: %v", err)
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(outer.Bytes, &oid)
	if err != nil || !oid.Equal(oidSPNEGO) {
		t.Fatalf("not SPNEGO: %v %v", oid, err)
	}
	var wrapper asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &wrapper); err != nil || wrapper.Tag != 0 {
		t.Fatalf("no NegTokenInit: %v", err)
	}
	var init negTokenInit
	if _, err := asn1.Unmarshal(wrapper.Bytes, &init); err != nil {
		t.Fatalf("NegTokenInit: %v", err)
	}
	return init
}

func decodeNegTokenResp(t *testing.T, token []byte) negTokenResp {
	t.Helper()
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(token, &outer); err != nil || outer.Class != asn1.ClassContextSpecific || outer.Tag != 1 {
		t.Fatalf("not a NegTokenResp: %v", err)
	}
	var resp negTokenResp
	if _, err := asn1.Unmarshal(outer.Bytes, &resp); err != nil {
		t.Fatalf("NegTokenResp: %v", err)
	}
	return resp
}

// checkKerberosToken checks a GSS-API Kerberos token (RFC 4121): the krb5
// OID, then a two-byte token ID.
func checkKerberosToken(t *testing.T, token []byte, id uint16) {
	t.Helper()
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(token, &outer); err != nil || outer.Class != asn1.ClassApplication || outer.Tag != 0 {
		t.Fatalf("mechanism token is not a GSS-API token: %v", err)
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(outer.Bytes, &oid)
	if err != nil || !oid.Equal(oidKRB5) && !oid.Equal(oidMSKRB5) {
		t.Fatalf("mechanism token's OID is %v, want Kerberos (%v)", oid, err)
	}
	if len(rest) < 2 || binary.BigEndian.Uint16(rest) != id {
		t.Fatalf("Kerberos token ID %x, want %04x", rest[:min(2, len(rest))], id)
	}
}

// checkNTLMMessage checks an NTLM message's signature and type.
func checkNTLMMessage(t *testing.T, msg []byte, msgType uint32) {
	t.Helper()
	if !bytes.HasPrefix(msg, ntlmSignature) || len(msg) < 12 {
		t.Fatalf("not an NTLM message: %x", msg[:min(12, len(msg))])
	}
	if got := binary.LittleEndian.Uint32(msg[8:]); got != msgType {
		t.Fatalf("NTLM message type %d, want %d", got, msgType)
	}
}
