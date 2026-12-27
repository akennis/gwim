// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/akennis/gwim"
)

func main() {
	// CLI flags for configuration
	serverAddr := flag.String("server-addr", "localhost:8443", "The address[:port] the server will listen on")
	certSubject := flag.String("cert-subject", "localhost", "The certificate's full Common Name or one of its DNS names (exact match, case-insensitive; run examples/list-certs to see the names in the store)")
	certFromCurrentUser := flag.Bool("cert-from-current-user", false, "Whether to pull the certificate from the CurrentUser store instead of LocalMachine")
	useNTLM := flag.Bool("use-ntlm", false, "Accept NTLM as well as Kerberos for authentication (required for non-domain or localhost scenarios)")
	ldapAddress := flag.String("ldap-address", "", "The address of the LDAP server")
	ldapUsersDN := flag.String("ldap-users-dn", "", "The DN for users in the LDAP server")
	ldapServiceAccountSPN := flag.String("ldap-service-account-spn", "", "The SPN for the service account in the LDAP server")
	allowedDomains := flag.String("allowed-domains", "", "Comma-separated domains users may authenticate from, e.g. \"CORP,corp.example.com\" (list both the NetBIOS and DNS forms). Empty accepts any trusted domain")
	channelBinding := flag.String("channel-binding", "when-supported", "Bind authentication to the TLS channel to stop relayed logins: off, when-supported or required")
	flag.Parse()

	if err := runMinServer(*serverAddr, *certSubject, *certFromCurrentUser, *useNTLM, *ldapAddress, *ldapUsersDN, *ldapServiceAccountSPN, *allowedDomains, *channelBinding); err != nil {
		log.Fatal(err)
	}
}

func runMinServer(serverAddr, certSubject string, certFromCurrentUser, useNTLM bool, ldapAddress, ldapUsersDN, ldapServiceAccountSPN, allowedDomains, channelBinding string) error {
	var bindingMode gwim.ChannelBindingMode
	switch channelBinding {
	case "", "off":
		bindingMode = gwim.ChannelBindingOff
	case "when-supported":
		bindingMode = gwim.ChannelBindingWhenSupported
	case "required":
		bindingMode = gwim.ChannelBindingRequired
	default:
		return fmt.Errorf("invalid --channel-binding %q: use off, when-supported or required", channelBinding)
	}

	// The group provider needs all three LDAP flags; with any missing it is
	// left out rather than failing startup.
	ldapEnabled := ldapAddress != "" && ldapUsersDN != "" && ldapServiceAccountSPN != ""
	if !ldapEnabled {
		log.Println("Warning: LDAP flags not all set, group provider will be disabled.")
	}

	// Initialize router
	router := http.NewServeMux()
	router.HandleFunc("/", minRootHandler)

	// --- Apply Middleware (in reverse order of actual execution) ---
	var handler http.Handler = router
	log.Println("AUTHN/Z: Configuring middleware chain...")

	// LDAP Group Provider (Optional): Enriches context with group info.
	if ldapEnabled {
		ldapProvider, err := gwim.NewLDAPProvider(
			gwim.WithLDAPAddress(ldapAddress),
			gwim.WithLDAPUsersDN(ldapUsersDN),
			gwim.WithLDAPServiceAccountSPN(ldapServiceAccountSPN),
			// This example treats every authenticated user as authorized, so
			// refuse accounts the directory no longer knows or has disabled.
			gwim.WithLDAPRejectUnknownUsers(),
			gwim.WithLDAPErrorHandlers(minLDAPErrorHandlers),
		)
		if err != nil {
			return fmt.Errorf("failed to create LDAP provider: %w", err)
		}
		handler = ldapProvider.Middleware(handler)
		log.Println("AUTHN/Z: --> Applied LDAP group provider")
	}

	// SSPI Provider: Performs Windows Authentication (Kerberos/NTLM).
	// This is the core of the gwim API.
	var sspiOpts []gwim.SSPIOption
	if useNTLM {
		sspiOpts = append(sspiOpts, gwim.WithNTLM())
	}
	// Without an allow-list, a same-named user from any other trusted domain
	// (or a local account on this machine) is indistinguishable by username.
	if allowedDomains != "" {
		sspiOpts = append(sspiOpts, gwim.WithAllowedDomains(strings.Split(allowedDomains, ",")...))
	} else {
		log.Println("Warning: --allowed-domains not set, users from any trusted domain will be accepted.")
	}
	// Channel binding ties each login to this server's TLS certificate, so an
	// authentication captured elsewhere cannot be relayed here. It also needs
	// gwim.ConfigureServer on the http.Server, below.
	sspiOpts = append(sspiOpts, gwim.WithChannelBinding(bindingMode))
	sspiOpts = append(sspiOpts, gwim.WithSSPIErrorHandlers(minSSPIErrorHandlers))
	sspiProvider, err := gwim.NewSSPIProvider(sspiOpts...)
	if err != nil {
		return fmt.Errorf("failed to create SSPI provider: %w", err)
	}
	handler = sspiProvider.Middleware(handler)
	log.Println("AUTHN/Z: --> Applied SSPI handler (Kerberos/NTLM)")

	// Cross-Origin Protection: the outermost handler. A browser attaches
	// Windows credentials automatically, including to requests that another
	// site makes it send, so reject cross-origin state-changing requests
	// (POST, PUT, DELETE, ...) before any authentication happens. GET and HEAD
	// are let through and must therefore never change state.
	handler = http.NewCrossOriginProtection().Handler(handler)
	log.Println("AUTHN/Z: --> Applied cross-origin protection (outermost)")

	// GetWin32CertExact fetches the cert from the Windows store once at startup so
	// that any configuration error (wrong subject, expired cert, etc.) is caught
	// here rather than on the first TLS handshake. The Exact variant only accepts
	// a certificate whose Common Name or DNS name is exactly certSubject; plain
	// GetWin32Cert takes the first certificate whose subject merely contains it.
	// Notes:
	// 1. resource cleanup not performed explicitly - cleaned by OS on proc exit
	// see examples/sec-win-server/main.go for explicit server shutdown and resource cleanup
	// 2. for zero downtime certificate rotation use gwim.GetCertificateFuncExact
	// see examples/sec-win-server/main.go for a usage reference
	certStore := gwim.CertStoreLocalMachine
	if certFromCurrentUser {
		certStore = gwim.CertStoreCurrentUser
	}
	certSource, err := gwim.GetWin32CertExact(certSubject, certStore)
	if err != nil {
		return fmt.Errorf("failed to load TLS certificate %q: %w", certSubject, err)
	}

	srv := &http.Server{
		Addr:    serverAddr,
		Handler: handler,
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

	// Required: prepares the server for the SSPI middleware (per-connection
	// IDs, and certificate capture for channel binding). Without it every
	// authenticated request is refused.
	if err := gwim.ConfigureServer(srv, sspiProvider); err != nil {
		return fmt.Errorf("failed to configure server: %w", err)
	}

	log.Printf("Starting minimal secure server on https://%s", srv.Addr)
	if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// minErrorPage returns an error handler that logs the error for the operator and
// answers the client with a fixed page. The error itself is never sent to the
// client: it can carry directory details such as user distinguished names and
// server addresses, and it is produced before the caller has been authenticated.
func minErrorPage(status int, title, message string) gwim.AuthErrorHandler {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("AUTHN/Z: [%s] %s (%d): %v", r.RemoteAddr, title, status, err)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		data := struct {
			Title   string
			Message string
		}{title, message}
		if templateErr := minErrorTemplate.Execute(w, data); templateErr != nil {
			log.Printf("ERROR: failed to execute error handler template: %v", templateErr)
		}
	}
}

// minSSPIErrorHandlers are the responses for failures in the SSPI middleware.
// OnGeneralError covers the ordinary challenge/response 401s; the two cases
// that are not a failed login get their own status.
var minSSPIErrorHandlers = gwim.AuthErrorHandlers{
	OnGeneralError:     minErrorPage(http.StatusUnauthorized, "Authentication Failed", "We could not sign you in with your Windows account."),
	OnInvalidToken:     minErrorPage(http.StatusBadRequest, "Bad Request", "The sign-in request was malformed."),
	OnIdentityError:    minErrorPage(http.StatusInternalServerError, "Sign-in Error", "You were signed in, but your identity could not be read. Please try again."),
	OnDomainNotAllowed: minErrorPage(http.StatusForbidden, "Access Denied", "Accounts from your domain are not permitted to use this application."),
}

// minLDAPErrorHandlers are the responses for failures in the LDAP middleware. A
// directory problem is an outage on our side, not a failed login, so it is a
// 503 rather than a 401.
var minLDAPErrorHandlers = gwim.AuthErrorHandlers{
	OnGeneralError: minErrorPage(http.StatusServiceUnavailable, "Service Unavailable", "Your account could not be looked up right now. Please try again shortly."),
	OnUnauthorized: minErrorPage(http.StatusUnauthorized, "Authentication Failed", "We could not sign you in with your Windows account."),
	OnUserNotFound: minErrorPage(http.StatusForbidden, "Access Denied", "Your account is not permitted to use this application."),
}

var minErrorTemplate = template.Must(template.New("error").Parse(`
<!DOCTYPE html>
<html>
<head>
    <title>{{.Title}}</title>
    <style>
        body { font-family: sans-serif; text-align: center; padding-top: 50px; }
        .error-box { display: inline-block; border: 1px solid #ff0000; padding: 20px; border-radius: 5px; background: #fff5f5; }
        h1 { color: #cc0000; }
    </style>
</head>
<body>
    <div class="error-box">
        <h1>{{.Title}}</h1>
        <p>{{.Message}}</p>
    </div>
</body>
</html>
`))

var minRootTemplate = template.Must(template.New("root").Parse(`
<!DOCTYPE html>
<html>
<head>
    <title>GWIM Minimal Welcome</title>
</head>
<body>
    <h1>Hello, {{.Username}}!</h1>
    {{if .Groups}}
        <p>You belong to the following LDAP groups:</p>
        <ul>
            {{range .Groups}}
                <li>{{.}}</li>
            {{end}}
        </ul>
    {{else}}
        <p>You are authenticated via SSPI (Kerberos/NTLM).</p>
    {{end}}
</body>
</html>
`))

type minRootData struct {
	Username string
	Groups   []string
}

func minRootHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	// gwim.User retrieves the authenticated username from the request context.
	username, ok := gwim.User(r)
	if !ok {
		log.Printf("AUTHN/Z: [%s] Unauthorized access to root handler.", r.RemoteAddr)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// gwim.UserGroups retrieves group memberships if the LDAP provider is active.
	groups, _ := gwim.UserGroups(r)
	log.Printf("AUTHN/Z: [%s] Root handler reached for user '%s'", r.RemoteAddr, username)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := minRootData{
		Username: username,
		Groups:   groups,
	}
	err := minRootTemplate.Execute(w, data)
	if err != nil {
		log.Printf("ERROR: failed to execute root handler template: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}
