// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/akennis/gwim"
)

func main() {
	serverAddr         := flag.String("server-addr",           "localhost:8443", "The address[:port] the server will listen on")
	certSubject        := flag.String("cert-subject",          "localhost",      "The certificate's full Common Name or one of its DNS names (exact match, case-insensitive; run examples/list-certs to see the names in the store)")
	certFromCurrentUser := flag.Bool("cert-from-current-user", false,            "Whether to pull the certificate from the CurrentUser store instead of LocalMachine")
	useNTLM            := flag.Bool("use-ntlm",                false,            "Accept NTLM as well as Kerberos (required for non-domain or localhost scenarios)")
	allowedDomains     := flag.String("allowed-domains",       "",               "Comma-separated domains users may authenticate from, e.g. \"CORP,corp.example.com\" (list both the NetBIOS and DNS forms). Empty accepts any trusted domain")
	channelBinding     := flag.String("channel-binding",       "when-supported", "Bind authentication to the TLS channel to stop relayed logins: off, when-supported or required")
	flag.Parse()

	var bindingMode gwim.ChannelBindingMode
	switch *channelBinding {
	case "", "off":
		bindingMode = gwim.ChannelBindingOff
	case "when-supported":
		bindingMode = gwim.ChannelBindingWhenSupported
	case "required":
		bindingMode = gwim.ChannelBindingRequired
	default:
		log.Fatalf("invalid --channel-binding %q: use off, when-supported or required", *channelBinding)
	}

	// This handler only reads. Before adding one that changes state, put
	// http.NewCrossOriginProtection() in front of the chain: browsers send
	// Windows credentials automatically, even on requests another site starts.
	// See "Security Considerations" in the README.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		username, _ := gwim.User(r)
		w.Write([]byte("Hello, " + username))
	})

	var sspiOpts []gwim.SSPIOption
	if *useNTLM {
		sspiOpts = append(sspiOpts, gwim.WithNTLM())
	}
	// Without an allow-list, a same-named user from any other trusted domain
	// (or a local account on this machine) is indistinguishable by username.
	if *allowedDomains != "" {
		sspiOpts = append(sspiOpts, gwim.WithAllowedDomains(strings.Split(*allowedDomains, ",")...))
	}
	// Channel binding ties each login to this server's TLS certificate, so an
	// authentication captured elsewhere cannot be relayed here. It also needs
	// gwim.ConfigureServer on the http.Server, below.
	sspiOpts = append(sspiOpts, gwim.WithChannelBinding(bindingMode))
	sspiProvider, err := gwim.NewSSPIProvider(sspiOpts...)
	if err != nil {
		log.Fatal(err)
	}

	certStore := gwim.CertStoreLocalMachine
	if *certFromCurrentUser {
		certStore = gwim.CertStoreCurrentUser
	}
	// The Exact variant only accepts a certificate whose Common Name or DNS
	// name is exactly --cert-subject; plain GetWin32Cert takes the first
	// certificate whose subject merely contains it.
	certSource, err := gwim.GetWin32CertExact(*certSubject, certStore)
	if err != nil {
		log.Fatal(err)
	}
	defer certSource.Close()

	srv := &http.Server{
		Addr:    *serverAddr,
		Handler: sspiProvider.Middleware(mux),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{certSource.Certificate},
			MinVersion:   tls.VersionTLS13,
		},
		// Bound how long a client may take to send its request headers and how
		// long an idle keep-alive connection is held, so slow or silent clients
		// cannot tie up connections indefinitely. MaxHeaderBytes is left at its
		// default: Kerberos tokens for users in many groups are large.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	// Required: prepares the server for the SSPI middleware. Without it every
	// authenticated request is refused.
	if err := gwim.ConfigureServer(srv, sspiProvider); err != nil {
		log.Fatal(err)
	}

	log.Fatal(srv.ListenAndServeTLS("", ""))
}
