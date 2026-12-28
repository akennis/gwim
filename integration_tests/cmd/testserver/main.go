// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/akennis/gwim"
)

func main() {
	addr := flag.String("addr", ":8080", "Address to listen on")
	useNTLM := flag.Bool("use-ntlm", true, "Use NTLM if true, otherwise Kerberos")
	certSubject := flag.String("cert-subject", "", "Serve the LocalMachine store's certificate with this exact name, which a browser can verify, instead of a self-signed one")
	binding := flag.String("channel-binding", "off", "off, when-supported or required. The integration client sends no channel bindings, so it needs off")
	echoToken := flag.Bool("echo-token", false, "Return the token that authenticated a /whoami request, so a test can replay it. Lab only")
	logTokens := flag.Bool("log-tokens", false, "Log every Negotiate token in full, the server's included, to capture test fixtures. Lab only")
	certRefreshRetry := flag.Duration("cert-refresh-retry", 0, "With -cert-subject: serve the certificate through GetCertificateFuncExact, which renews it from the store when it is within gwim.DefaultRefreshThreshold of expiry, trying at most once per this interval. 0 loads it once at startup")
	flag.Parse()

	var bindingMode gwim.ChannelBindingMode
	switch *binding {
	case "off":
		bindingMode = gwim.ChannelBindingOff
	case "when-supported":
		bindingMode = gwim.ChannelBindingWhenSupported
	case "required":
		bindingMode = gwim.ChannelBindingRequired
	default:
		log.Fatalf("invalid -channel-binding %q: use off, when-supported or required", *binding)
	}
	serverMode := mechKerberos
	if *useNTLM {
		serverMode = mechNTLM
	}

	mux := http.NewServeMux()
	// Who the server authenticated, and how, for a browser test to check: a
	// 200 alone could hide a fallback to NTLM. mechanism is read from the
	// token the server received; domain is the realm for Kerberos
	// (corp.example.com) and the NetBIOS name for NTLM (corp).
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		username, ok := gwim.User(r)
		if !ok {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		domain, _ := gwim.UserDomain(r)
		seen := requestObserved(r)
		fmt.Fprintf(os.Stderr, "TestServer: whoami %s, domain %s, mechanism %s\n", username, domain, seen.mechanism)
		reply := map[string]string{
			"user":       username,
			"domain":     domain,
			"mechanism":  seen.mechanism,
			"serverMode": serverMode,
			"proto":      r.Proto,
		}
		// The client already holds this token; it comes back so that the
		// test can send it again and check that the server refuses it.
		if *echoToken && seen.token != nil {
			reply["token"] = base64.StdEncoding.EncodeToString(seen.token)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(reply)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if username, ok := gwim.User(r); ok {
			fmt.Fprintf(os.Stderr, "TestServer: Authenticated user %s\n", username)
			fmt.Fprintf(w, "Hello, %s", username)
		} else {
			fmt.Fprintf(os.Stderr, "TestServer: Unauthorized access\n")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
		}
	})

	var sspiOpts []gwim.SSPIOption
	if *useNTLM {
		sspiOpts = append(sspiOpts, gwim.WithNTLM())
	}
	// Off by default: the integration client drives SSPI directly and sends
	// no channel bindings, which binding would refuse. Browsers send them.
	sspiOpts = append(sspiOpts, gwim.WithChannelBinding(bindingMode))
	sspiOpts = append(sspiOpts, gwim.WithSSPIErrorHandlers(loggedErrorHandlers))
	sspiProvider, err := gwim.NewSSPIProvider(sspiOpts...)
	if err != nil {
		log.Fatalf("Failed to create SSPI provider: %v", err)
	}

	// gwim authenticates only over TLS. Without -cert-subject the
	// certificate is made for this run; the integration client does not
	// verify it.
	tlsConfig := &tls.Config{}
	var certCloser io.Closer
	switch {
	case *certSubject != "" && *certRefreshRetry > 0:
		getCert, closer, err := gwim.GetCertificateFuncExact(*certSubject, gwim.CertStoreLocalMachine, gwim.DefaultRefreshThreshold, *certRefreshRetry)
		if err != nil {
			log.Fatalf("Failed to load the certificate %q: %v", *certSubject, err)
		}
		tlsConfig.GetCertificate = logServedCertificate(getCert, os.Stderr)
		certCloser = closer
	case *certSubject != "":
		source, err := gwim.GetWin32CertExact(*certSubject, gwim.CertStoreLocalMachine)
		if err != nil {
			log.Fatalf("Failed to load the certificate %q: %v", *certSubject, err)
		}
		tlsConfig.Certificates = []tls.Certificate{source.Certificate}
	case *certRefreshRetry > 0:
		log.Fatalf("-cert-refresh-retry needs -cert-subject")
	default:
		cert, err := selfSignedCert()
		if err != nil {
			log.Fatalf("Failed to create a certificate: %v", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	server := &http.Server{
		Addr:      *addr,
		Handler:   observeTokens(sspiProvider.Middleware(mux), *logTokens),
		TLSConfig: tlsConfig,
	}

	if err := gwim.ConfigureServer(server, sspiProvider); err != nil {
		log.Fatalf("Failed to configure server: %v", err)
	}

	// Print actual address if port 0 was used
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", *addr, err)
	}
	fmt.Printf("Test server listening on https://%s (NTLM=%v, channel binding %s)\n", ln.Addr().String(), *useNTLM, *binding)

	// Graceful shutdown
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	go func() {
		if err := server.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failure: %v", err)
		}
	}()

	<-stop
	fmt.Println("Shutting down server...")

	// Create a deadline to wait for.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}
	if certCloser != nil {
		if err := certCloser.Close(); err != nil {
			log.Printf("Failed to release the certificate: %v", err)
		}
	}

	fmt.Println("Server exiting")
}

// logged answers with the status gwim's default handler uses, and logs why.
// The page also gives the reason and the mechanism of the token the server
// received, so that a browser test can say why it was refused without the
// server's log. Only a test server may do that: the reason can carry details
// of the directory and the server.
func logged(status int, title string) gwim.AuthErrorHandler {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		mechanism := recordedMechanism(r)
		fmt.Fprintf(os.Stderr, "TestServer: %s %s %s from %s: %d: %v [token: %s]\n", r.Proto, r.Method, r.URL.Path, r.RemoteAddr, status, err, mechanism)
		http.Error(w, fmt.Sprintf("%s: %v [token: %s]", title, err, mechanism), status)
	}
}

var loggedErrorHandlers = gwim.AuthErrorHandlers{
	OnUnauthorized:     logged(http.StatusUnauthorized, "Unauthorized"),
	OnInvalidToken:     logged(http.StatusBadRequest, "Invalid Token"),
	OnAuthFailed:       logged(http.StatusUnauthorized, "Authentication Failed"),
	OnIdentityError:    logged(http.StatusInternalServerError, "Identity Error"),
	OnDomainNotAllowed: logged(http.StatusForbidden, "Forbidden"),
	OnTLSRequired:      logged(http.StatusForbidden, "HTTPS Required"),
}

// selfSignedCert makes a throwaway certificate for this machine's names and
// loopback addresses.
func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	names := []string{"localhost"}
	if host, err := os.Hostname(); err == nil {
		names = append(names, host)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "gwim testserver"},
		DNSNames:     names,
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// logServedCertificate logs to w, once per change, which certificate getCert
// serves: its thumbprint as Windows shows it, its expiry, and the time of the
// first handshake that got it. gwim refreshes the certificate silently, so
// this is how the lab's server log shows when a rotation happened.
//
// Getting the certificate, comparing it with the last one and logging it
// happen under one lock. Otherwise two handshakes racing across a rotation
// could record their certificates out of order and log the old certificate
// again after the new one, a reverse change that never happened, which
// rotate-certs.ps1 would rightly fail. getCert only reads gwim's cache, so
// holding the lock across it costs a test server nothing.
func logServedCertificate(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error), w io.Writer) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var (
		mu   sync.Mutex
		last string
	)
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		cert, err := getCert(hello)
		if err != nil || cert == nil || len(cert.Certificate) == 0 {
			return cert, err
		}
		thumbprint := strings.ToUpper(fmt.Sprintf("%x", sha1.Sum(cert.Certificate[0])))
		if thumbprint == last {
			return cert, nil
		}
		last = thumbprint
		expiry := "unknown"
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			expiry = leaf.NotAfter.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(w, "TestServer: serving certificate %s, expires %s, from %s\n", thumbprint, expiry, time.Now().UTC().Format("2006-01-02T15:04:05.000Z"))
		return cert, nil
	}
}
