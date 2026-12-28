// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows && integration

// Package certrotation checks, in the Azure lab, that a running gwim server
// moves to a renewed certificate on its own, and that Kerberos logins with
// channel binding required keep working through the change and after the old
// certificate expires.
//
// It runs on cli01 as a domain user, against testserver on web01 started with
// -cert-refresh-retry. The certificate changes happen on web01, made by
// integration_tests/azure/scripts/rotate-certs.ps1; the two sides take turns
// through marker blobs in the lab's storage container. See
// integration_tests/azure/README.md.
package certrotation

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/user"
	"strings"
	"testing"
	"time"

	"github.com/akennis/gwim"
)

var (
	serverURL   = flag.String("server-url", "", "https URL of testserver with -cert-subject gwim-rotation, -cert-refresh-retry and -channel-binding required")
	stepTimeout = flag.Duration("step-timeout", 3*time.Minute, "how long to wait for web01 to finish a step")
	signalsFile = flag.String("signals", "", `JSON file {"url": "<container URL>/rotation/<runId>", "sas": "<SAS query>"} naming where the marker blobs go. A file, so that the SAS stays out of the command line the lab logs`)
)

// ready is what web01 sends once the server is up, serving the old
// certificate. Thumbprints are SHA-1 in upper-case hex, as Windows shows them.
type ready struct {
	Old          string `json:"old"`
	Renewal      string `json:"renewal"`
	Decoy        string `json:"decoy"`
	Root         string `json:"root"` // base64 DER of the run's throwaway root
	RetrySeconds int    `json:"retrySeconds"`
}

func TestCertificateRotation(t *testing.T) {
	if *serverURL == "" {
		t.Fatal("-server-url is required")
	}
	u, err := url.Parse(*serverURL)
	if err != nil {
		t.Fatal(err)
	}
	sig := newSignals(t)
	t.Cleanup(func() {
		if t.Failed() {
			sig.send("abort-client", nil)
		}
	})

	// Step 0-1: ask web01 to issue the certificates and start the server.
	sig.send("client-waiting", nil)
	var r ready
	if err := json.Unmarshal(sig.wait("ready"), &r); err != nil {
		t.Fatalf("ready: %v", err)
	}
	rootDER, err := base64.StdEncoding.DecodeString(r.Root)
	if err != nil {
		t.Fatalf("ready: root: %v", err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("ready: root: %v", err)
	}
	if r.RetrySeconds <= 0 || r.Old == "" || r.Renewal == "" || r.Decoy == "" {
		t.Fatalf("ready is incomplete: %+v", r)
	}
	retry := time.Duration(r.RetrySeconds) * time.Second
	c := &checker{t: t, host: u.Host, url: u.JoinPath("whoami").String(), spnHost: u.Hostname(), root: root, r: r}
	t.Logf("old %s, renewal %s, decoy %s, retry interval %v", r.Old, r.Renewal, r.Decoy, retry)

	// Step 2: the old certificate, before any renewal is in the store.
	oldLeaf := c.mustServe(r.Old, "before the renewal")
	t.Logf("old certificate expires %s", oldLeaf.NotAfter.UTC().Format(time.RFC3339))
	if time.Until(oldLeaf.NotAfter) > gwim.DefaultRefreshThreshold {
		t.Fatalf("the old certificate expires %s, outside the refresh window, so the server would never look for a renewal", oldLeaf.NotAfter)
	}
	c.mustLoginFresh(r.Old, "before the renewal")
	// H: one connection held open across the rotation. It completed its TLS
	// handshake with the old certificate, so later logins on it must bind to
	// that one, even after new connections get the renewal.
	held, heldClose := c.transport(true)
	defer heldClose()
	c.mustLogin(held, r.Old, "on the held connection, before the renewal")
	sig.send("baseline-done", nil)

	// Step 3: the renewal and a decoy are in the store, but the service
	// account cannot read the renewal's key and the decoy is not for server
	// authentication. The server must keep serving the old certificate.
	sig.wait("renewal-locked")
	until := time.Now().Add(4 * retry)
	for n := 0; time.Now().Before(until) || n < 5; n++ {
		c.mustServe(r.Old, "while the renewal's key is locked")
		time.Sleep(retry / 4)
	}
	c.mustLoginFresh(r.Old, "while the renewal's key is locked")
	sig.send("locked-checked", nil)

	// Step 4: the renewal's key is readable. New connections must move to it
	// within a few retry intervals, and never go back.
	// web01 marks the time it unlocked the key in the marker, on its own
	// clock; the lab's machines agree to within milliseconds.
	unlockedBody := sig.wait("renewal-unlocked")
	seen := time.Now()
	unlocked, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(unlockedBody)))
	if err != nil {
		t.Logf("renewal-unlocked carries no time (%q); timing from when this test saw it", unlockedBody)
		unlocked = seen
	}
	deadline := time.Now().Add(3*retry + 30*time.Second)
	attempts := 0
	var moved time.Time
	for {
		attempts++
		thumb, leaf := c.served()
		moved = time.Now()
		switch thumb {
		case r.Renewal:
		case r.Old:
			if time.Now().After(deadline) {
				t.Fatalf("the server still serves the old certificate %v after the renewal's key became readable", 3*retry+30*time.Second)
			}
			time.Sleep(time.Second)
			continue
		default:
			t.Fatalf("the server serves %s, neither the old certificate nor the renewal (decoy %s)", describe(thumb, leaf), r.Decoy)
		}
		break
	}
	t.Logf("key unlocked on web01 at %s; this test saw the marker at %s, %v later",
		stamp(unlocked), stamp(seen), seen.Sub(unlocked).Round(time.Millisecond))
	t.Logf("the server moved to the renewal by %s: %v after the key was unlocked, %v after this test saw it, on connection %d (retry interval %v)",
		stamp(moved), moved.Sub(unlocked).Round(time.Millisecond), moved.Sub(seen).Round(time.Millisecond), attempts, retry)
	for range 20 {
		c.mustServe(r.Renewal, "after the move to the renewal")
	}
	c.mustLoginFresh(r.Renewal, "after the move to the renewal")
	c.mustLoginReused(held, r.Old, "on the held connection, after the move to the renewal")

	// Step 5: past the old certificate's expiry, with a margin for the two
	// machines' clocks. Log in now and then on the way, so a gap in service
	// would show.
	expired := oldLeaf.NotAfter.Add(time.Minute)
	t.Logf("waiting until %s, a minute after the old certificate expires", expired.UTC().Format(time.RFC3339))
	for time.Now().Before(expired) {
		time.Sleep(min(30*time.Second, time.Until(expired)+time.Second))
		c.mustLoginFresh(r.Renewal, "while waiting for the old certificate to expire")
	}
	c.mustServe(r.Renewal, "after the old certificate expired")
	c.mustLoginFresh(r.Renewal, "after the old certificate expired")
	sig.send("expiry-checked", nil)

	// Step 6: web01 deletes the old certificate, as an administrator would.
	sig.wait("old-removed")
	c.mustServe(r.Renewal, "after the old certificate was removed")
	c.mustLoginFresh(r.Renewal, "after the old certificate was removed")
	sig.send("done", nil)
}

type checker struct {
	t       *testing.T
	host    string // host:port
	url     string
	spnHost string
	root    *x509.Certificate
	r       ready
}

// served opens a new TLS connection and returns the thumbprint and leaf of
// the certificate the server presented on it. The connection is not
// verified here; callers compare the thumbprint with the one they expect.
func (c *checker) served() (string, *x509.Certificate) {
	c.t.Helper()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 15 * time.Second},
		Config:    &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", c.host)
	if err != nil {
		c.t.Fatalf("TLS connection to %s: %v", c.host, err)
	}
	defer conn.Close()
	leaf := conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
	return thumbprint(leaf), leaf
}

// mustServe checks that a new connection presents the certificate want and
// that it chains to the run's root for server authentication.
func (c *checker) mustServe(want, when string) *x509.Certificate {
	c.t.Helper()
	thumb, leaf := c.served()
	if thumb != want {
		c.t.Fatalf("%s: the server presented %s, want %s", when, describe(thumb, leaf), c.name(want))
	}
	if err := c.verify(leaf); err != nil {
		c.t.Fatalf("%s: %v", when, err)
	}
	return leaf
}

// verify checks leaf against the run's throwaway root. The host name is not
// checked: these certificates are named gwim-rotation, not web01, so that
// the lab's other servers never pick them up. The thumbprint checks stand in
// for it, and are stricter.
func (c *checker) verify(leaf *x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(c.root)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return fmt.Errorf("%s does not verify against the run's root: %w", c.name(thumbprint(leaf)), err)
	}
	return nil
}

func (c *checker) name(thumb string) string {
	switch thumb {
	case c.r.Old:
		return "the old certificate " + thumb
	case c.r.Renewal:
		return "the renewal " + thumb
	case c.r.Decoy:
		return "the decoy " + thumb
	}
	return thumb
}

// transport returns a Negotiate transport, as the lab's other Windows suites
// build it: Kerberos with mutual authentication, and channel binding, which
// the transport adds to every login for the connection it runs on. With keep
// false every login gets a new connection; with keep true there is one
// connection, held as long as the server keeps it.
func (c *checker) transport(keep bool) (http.RoundTripper, func()) {
	c.t.Helper()
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.ForceAttemptHTTP2 = false
	base.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	base.TLSClientConfig = &tls.Config{
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: true, // verified below, against the run's root
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the server presented no certificate")
			}
			return c.verify(cs.PeerCertificates[0])
		},
	}
	if keep {
		base.MaxConnsPerHost = 1
		base.MaxIdleConnsPerHost = 1
		base.IdleConnTimeout = 0
	} else {
		base.DisableKeepAlives = true
	}
	rt, closer, err := gwim.NewNegotiateTransport("HTTP/"+c.spnHost,
		gwim.WithClientBaseTransport(base),
		gwim.WithClientAllowedHosts(c.spnHost),
		gwim.WithClientRequireMutualAuth())
	if err != nil {
		c.t.Fatal(err)
	}
	return rt, func() { closer.Close(); base.CloseIdleConnections() }
}

// mustLoginFresh is mustLogin on a new connection.
func (c *checker) mustLoginFresh(want, when string) {
	c.t.Helper()
	rt, done := c.transport(false)
	defer done()
	c.mustLogin(rt, want, when)
}

// login asks /whoami through rt and checks that the server authenticated
// this user with Kerberos. It returns the thumbprint of the certificate
// presented on the connection the login ran on, which channel binding tied
// it to, and whether that connection was reused.
func (c *checker) login(rt http.RoundTripper, when string) (string, bool) {
	c.t.Helper()
	reused := false
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		c.t.Fatalf("%s: login: %v", when, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("%s: login: status %d: %s", when, resp.StatusCode, bytes.TrimSpace(body))
	}
	var who struct{ User, Mechanism string }
	if err := json.Unmarshal(body, &who); err != nil {
		c.t.Fatalf("%s: /whoami: %v: %s", when, err, body)
	}
	if who.Mechanism != "Kerberos" {
		c.t.Fatalf("%s: the server received a %s token, want Kerberos", when, who.Mechanism)
	}
	me, err := user.Current()
	if err != nil {
		c.t.Fatal(err)
	}
	sam := me.Username[strings.LastIndex(me.Username, `\`)+1:]
	if !strings.EqualFold(who.User[strings.LastIndex(who.User, `\`)+1:], sam) {
		c.t.Fatalf("%s: the server authenticated %q, want %s", when, who.User, sam)
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		c.t.Fatalf("%s: the response came without TLS", when)
	}
	return thumbprint(resp.TLS.PeerCertificates[0]), reused
}

// mustLogin logs in and checks that the login was bound to want.
func (c *checker) mustLogin(rt http.RoundTripper, want, when string) {
	c.t.Helper()
	if got, _ := c.login(rt, when); got != want {
		c.t.Fatalf("%s: the login ran on a connection with %s, want %s", when, c.name(got), c.name(want))
	}
}

// mustLoginReused is mustLogin on a connection that already existed.
func (c *checker) mustLoginReused(rt http.RoundTripper, want, when string) {
	c.t.Helper()
	got, reused := c.login(rt, when)
	if !reused {
		c.t.Fatalf("%s: the transport opened a new connection; the held one was lost", when)
	}
	if got != want {
		c.t.Fatalf("%s: the login ran on a connection with %s, want %s", when, c.name(got), c.name(want))
	}
}

func thumbprint(cert *x509.Certificate) string {
	return strings.ToUpper(fmt.Sprintf("%x", sha1.Sum(cert.Raw)))
}

// stamp formats t as UTC with milliseconds, as the server's log does.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func describe(thumb string, leaf *x509.Certificate) string {
	return fmt.Sprintf("%s (%s, expires %s)", thumb, leaf.Subject, leaf.NotAfter.UTC().Format(time.RFC3339))
}

// signals are marker blobs under the run's folder: each side sends one when
// it has finished a step, and waits for the other's. Either side sends an
// abort-* marker when it fails, so the other stops at once.
type signals struct {
	t      *testing.T
	prefix string
	sas    string
	client *http.Client
}

func newSignals(t *testing.T) *signals {
	if *signalsFile == "" {
		t.Fatal("-signals is required")
	}
	raw, err := os.ReadFile(*signalsFile)
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ URL, SAS string }
	if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), &f); err != nil {
		t.Fatalf("%s: %v", *signalsFile, err)
	}
	if f.URL == "" || f.SAS == "" {
		t.Fatalf("%s needs url and sas", *signalsFile)
	}
	return &signals{t: t, prefix: strings.TrimSuffix(f.URL, "/"), sas: strings.TrimPrefix(f.SAS, "?"), client: &http.Client{Timeout: 30 * time.Second}}
}

func (s *signals) url(name string) string { return s.prefix + "/" + name + "?" + s.sas }

func (s *signals) send(name string, body []byte) {
	s.t.Helper()
	if body == nil {
		body = []byte(time.Now().UTC().Format(time.RFC3339))
	}
	var lastErr error
	for range 5 {
		req, err := http.NewRequest(http.MethodPut, s.url(name), bytes.NewReader(body))
		if err != nil {
			s.t.Fatal(err)
		}
		req.Header.Set("x-ms-blob-type", "BlockBlob")
		resp, err := s.client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode/100 == 2 {
				return
			}
			err = fmt.Errorf("status %d", resp.StatusCode)
		}
		lastErr = err
		time.Sleep(2 * time.Second)
	}
	// An abort that cannot be sent only makes web01 wait for its timeout.
	if strings.HasPrefix(name, "abort") {
		s.t.Logf("could not send %s: %v", name, lastErr)
		return
	}
	s.t.Fatalf("could not send %s: %v", name, lastErr)
}

// get returns the marker's content, or nil if it is not there yet.
func (s *signals) get(name string) ([]byte, error) {
	resp, err := s.client.Get(s.url(name))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func (s *signals) wait(name string) []byte {
	s.t.Helper()
	deadline := time.Now().Add(*stepTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if body, err := s.get(name); err != nil {
			lastErr = err
		} else if body != nil {
			return body
		}
		if body, _ := s.get("abort-web"); body != nil {
			s.t.Fatalf("web01 gave up while this test waited for %s: %s", name, body)
		}
		time.Sleep(2 * time.Second)
	}
	s.t.Fatalf("timed out waiting for web01's %s (last error: %v)", name, lastErr)
	return nil
}
