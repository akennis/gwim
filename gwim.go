// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package gwim

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	iauth "github.com/akennis/gwim/internal/auth"
	icert "github.com/akennis/gwim/internal/cert"
	"github.com/akennis/gwim/internal/contract"
	"github.com/alexbrainman/sspi"
)

// --- Re-exported types ---
//
// These type aliases are the only way callers should interact with the types
// defined in the internal packages. Importing github.com/akennis/gwim is the
// only import required to use this library.

// AuthErrorHandler is a function type for handling an authentication or
// authorisation error. Assign one to any field of AuthErrorHandlers to
// override the default behaviour for that specific error category.
type AuthErrorHandler = iauth.AuthErrorHandler

// AuthErrorHandlers configures the error-handling behaviour of the
// authentication middleware. Pass one to WithSSPIErrorHandlers or
// WithLDAPErrorHandlers. Any field left nil falls back to the built-in
// default for that category; set OnGeneralError as a single catch-all for
// request errors. OnGeneralError does not stand in for OnInternalError or
// OnServerNotConfigured: their errors carry internal diagnostics, so they keep
// their generic 500 defaults unless set explicitly.
type AuthErrorHandlers = iauth.AuthErrorHandlers

// ContractViolation is the error AuthErrorHandlers.OnInternalError receives:
// a precondition, postcondition or invariant of this library that did not
// hold - a bug in gwim, not a problem with the request. The request it was
// raised on has been refused. Recognise it with errors.As and report it.
type ContractViolation = contract.Violation

// ErrServerNotConfigured is wrapped by the error
// AuthErrorHandlers.OnServerNotConfigured receives: the request arrived on an
// http.Server that ConfigureServer was not applied to, and was refused.
var ErrServerNotConfigured = iauth.ErrServerNotConfigured

// ErrTLSRequired is the error AuthErrorHandlers.OnTLSRequired receives: the
// request reached the authentication middleware over plain HTTP and was
// refused before any challenge was sent. The middleware only authenticates
// over TLS that terminates in this process; there is no option to turn this
// off.
var ErrTLSRequired = iauth.ErrTLSRequired

// ErrTooManyHandshakes is the error AuthErrorHandlers.OnAuthFailed receives
// when a login needs a second leg but the SSPIProvider already holds as many
// half-finished handshakes as WithMaxPendingHandshakes allows, none of them
// stale. The default OnAuthFailed answers 401 Unauthorized; a handler that
// recognises it with errors.Is may answer 503 Service Unavailable instead.
var ErrTooManyHandshakes = iauth.ErrTooManyHandshakes

// DefaultMaxPendingHandshakes is the cap WithMaxPendingHandshakes sets when
// the option is not given.
const DefaultMaxPendingHandshakes = iauth.DefaultMaxPendingHandshakes

// --- Context helpers ---

// User returns the authenticated username from the request context.
// The second return value is false if no user has been set.
//
// The name carries no domain: CORP\alice, PARTNER\alice and a local account
// WEBSRV01\alice all yield "alice". Unless WithAllowedDomains limits who can
// authenticate, check UserDomain too before treating the name as one of your
// own accounts.
func User(r *http.Request) (string, bool) {
	requireRequest(r, "User")
	username, ok := r.Context().Value(iauth.ContextKeyUsername).(string)
	if !ok || username == "" {
		return "", false
	}
	return username, true
}

// SetUser injects a username into the request context, normalising it first.
// It restores the name only, which is not a whole identity: the SSPI
// middleware authenticates a request that has a username but no domain again,
// and the LDAP middleware refuses one. To resume a session without re-running
// SSPI, use SetIdentity.
// An empty username is stored as-is; User(r) will return ("", false) for it
// since empty strings are treated as "no authenticated user."
func SetUser(r *http.Request, username string) *http.Request {
	requireRequest(r, "SetUser")
	username = iauth.NormalizeUsername(username)
	ctx := context.WithValue(r.Context(), iauth.ContextKeyUsername, username)
	return r.WithContext(ctx)
}

// UserDomain returns the domain or realm the authenticated user belongs to,
// lower-cased: the Kerberos realm ("corp.example.com") or the NTLM NetBIOS
// domain ("corp"). The second return value is false if none was recorded -
// for instance when a session was resumed with SetUser alone.
func UserDomain(r *http.Request) (string, bool) {
	requireRequest(r, "UserDomain")
	domain, ok := r.Context().Value(iauth.ContextKeyUserDomain).(string)
	if !ok || domain == "" {
		return "", false
	}
	return domain, true
}

// SetUserDomain injects the user's domain into the request context,
// lower-casing it. Use it together with SetUser when resuming a session so
// that UserDomain keeps working on resumed requests, and so that the LDAP
// middleware can still tell a user of your domain from a same-named user of
// another one.
func SetUserDomain(r *http.Request, domain string) *http.Request {
	requireRequest(r, "SetUserDomain")
	ctx := context.WithValue(r.Context(), iauth.ContextKeyUserDomain, strings.ToLower(domain))
	return r.WithContext(ctx)
}

// SetIdentity restores a user's whole identity - the username and the domain
// it authenticated from - in one call. Use it to resume a session without
// re-running SSPI: store UserDomain(r) in the session next to User(r) and pass
// both here.
//
// Both are required. A username without its domain cannot be told apart from
// a same-named account of another domain (PARTNER\alice from CORP\alice), so
// the request fails closed: the SSPI middleware authenticates it again, and
// the LDAP middleware, which checks the domain before looking up the bare
// sAMAccountName, refuses it. An empty domain therefore restores nothing.
func SetIdentity(r *http.Request, username, domain string) *http.Request {
	return SetUserDomain(SetUser(r, username), domain)
}

// UserGroups returns the authenticated user's group memberships from the
// request context. The second return value is false if no groups are present.
// After the LDAP middleware runs, it returns ([]string{}, true) for users
// with no group memberships, distinguishing "no groups" from "LDAP didn't run."
func UserGroups(r *http.Request) ([]string, bool) {
	requireRequest(r, "UserGroups")
	groups, ok := r.Context().Value(iauth.ContextKeyUserGroups).([]string)
	if !ok {
		return nil, false
	}
	return groups, true
}

// SetUserGroups injects group memberships into the request context.
// Use this to resume a session with cached groups without re-running LDAP.
func SetUserGroups(r *http.Request, groups []string) *http.Request {
	requireRequest(r, "SetUserGroups")
	ctx := context.WithValue(r.Context(), iauth.ContextKeyUserGroups, groups)
	return r.WithContext(ctx)
}

// UserAttributes returns the additional Active Directory attributes fetched for
// the authenticated user, keyed by a lower-cased attribute name. Populate the
// set to fetch with WithLDAPUserAttributes. The second return value is false
// until either the LDAP middleware or SetUserAttributes has run; afterwards it
// is true even when the map is empty, so "middleware ran" stays distinct from
// "the user has no such attribute."
func UserAttributes(r *http.Request) (map[string][]string, bool) {
	requireRequest(r, "UserAttributes")
	attrs, ok := r.Context().Value(iauth.ContextKeyUserAttributes).(map[string][]string)
	if !ok {
		return nil, false
	}
	return attrs, true
}

// UserAttribute returns the first value of one Active Directory attribute
// fetched for the authenticated user. name is matched case-insensitively. The
// second return value is false when the attribute was not requested, the
// directory held no value for it, or the enriching middleware has not run.
func UserAttribute(r *http.Request, name string) (string, bool) {
	attrs, ok := UserAttributes(r)
	if !ok {
		return "", false
	}
	vals := attrs[strings.ToLower(name)]
	if len(vals) == 0 || vals[0] == "" {
		return "", false
	}
	return vals[0], true
}

// UserMail returns the authenticated user's mail attribute - their real Active
// Directory email address. It is shorthand for UserAttribute(r, "mail") and
// requires "mail" to have been passed to WithLDAPUserAttributes.
func UserMail(r *http.Request) (string, bool) {
	return UserAttribute(r, "mail")
}

// SetUserAttributes injects Active Directory attributes into the request
// context, keyed as UserAttributes returns them. Use it to resume a session
// with cached attributes without re-querying the directory; cache and restore
// them together with the groups from SetUserGroups so a resumed request never
// carries one without the other.
func SetUserAttributes(r *http.Request, attrs map[string][]string) *http.Request {
	requireRequest(r, "SetUserAttributes")
	ctx := context.WithValue(r.Context(), iauth.ContextKeyUserAttributes, attrs)
	return r.WithContext(ctx)
}

// requireRequest panics with a clear message when a context helper is handed
// a nil request - a programming error, reported the way net/http reports a
// nil handler, rather than as a nil dereference deep inside the helper.
func requireRequest(r *http.Request, fn string) {
	if r == nil {
		panic("gwim: " + fn + " called with a nil *http.Request")
	}
}

// applyOptions applies opts to cfg in order. A nil option is a programming
// error that would otherwise panic on the call, so it is reported instead.
func applyOptions[C any, O ~func(*C)](cfg *C, opts []O) error {
	for i, o := range opts {
		if o == nil {
			return fmt.Errorf("gwim: option %d of %d is nil", i+1, len(opts))
		}
		o(cfg)
	}
	return nil
}

// --- SSPI Provider ---

type sspiConfig struct {
	useNTLM        bool
	errHandlers    AuthErrorHandlers
	allowedDomains []string
	channelBinding ChannelBindingMode
	maxPending     int
}

// SSPIOption configures an SSPIProvider.
type SSPIOption func(*sspiConfig)

// WithNTLM lets the SSPIProvider accept NTLM as well as Kerberos. NTLM is
// needed for non-domain or localhost scenarios.
//
// Without this option - the default - the provider accepts Kerberos and
// nothing else: it offers only the Negotiate scheme, refuses a raw NTLM
// token at once, and refuses a Negotiate handshake that settles on NTLM, or
// on any package but Kerberos, once it completes. Leave the option out
// wherever Kerberos must be required.
//
// With it the provider offers both the Negotiate and the NTLM schemes and
// accepts a handshake that ends in Kerberos or NTLM under either: clients
// that can use Kerberos still do, and the rest fall back to NTLM. Every NTLM
// login takes two legs on one HTTP/1.1 connection; see ConfigureServer.
func WithNTLM() SSPIOption {
	return func(c *sspiConfig) {
		c.useNTLM = true
	}
}

// WithSSPIErrorHandlers overrides the default error-handling behaviour of the
// SSPI middleware. Any field left nil falls back to the built-in default.
func WithSSPIErrorHandlers(h AuthErrorHandlers) SSPIOption {
	return func(c *sspiConfig) {
		c.errHandlers = h
	}
}

// WithAllowedDomains restricts authentication to clients that belong to one of
// the listed domains, compared case-insensitively. A client from any other
// domain is refused with 403 Forbidden (override with
// AuthErrorHandlers.OnDomainNotAllowed).
//
// Kerberos reports the client's realm as a DNS name ("CORP.EXAMPLE.COM") and
// NTLM reports the NetBIOS domain name ("CORP"), so list both forms.
//
// Without this option a user from any domain the server trusts - another domain
// of the forest, an externally trusted domain, or a local account on the server
// itself - is accepted, and User alone cannot tell them apart from a same-named
// user of your own domain. Set it wherever more than one such source of
// accounts exists.
func WithAllowedDomains(domains ...string) SSPIOption {
	return func(c *sspiConfig) {
		c.allowedDomains = append(c.allowedDomains, domains...)
	}
}

// WithMaxPendingHandshakes caps the logins the provider keeps between legs,
// DefaultMaxPendingHandshakes when not given. Every NTLM login takes two legs;
// Kerberos usually finishes in one. Each login kept holds a Windows security
// context, and any client, before it has authenticated, can start one, so
// the cap bounds what unauthenticated clients can make the server hold. Once
// it is reached, a new login that needs a second leg takes the place of the
// longest-waiting one if that has expired (after a minute) or has waited
// more than a second for its next leg; a client sends that leg as soon as it
// has the challenge, so such a login is most likely abandoned. Only while
// every login kept is fresher is the new one refused, through
// AuthErrorHandlers.OnAuthFailed with ErrTooManyHandshakes. Logins also leave
// the cap when they finish or their connections close. The cap does
// not count the context a request holds while Windows processes its token:
// that context is released, or kept under the cap, before the request is
// answered. A login that finishes in one leg is never refused by the cap,
// so the number of requests served at once, which the cap does not limit,
// bounds those contexts. n must be positive.
func WithMaxPendingHandshakes(n int) SSPIOption {
	return func(c *sspiConfig) {
		c.maxPending = n
		if n == 0 {
			// Zero means "default" inside; asked for explicitly, it is an
			// error like any other non-positive cap.
			c.maxPending = -1
		}
	}
}

// ChannelBindingMode selects how SSPIProvider binds an authentication to the
// TLS channel it arrived on. See WithChannelBinding.
type ChannelBindingMode = iauth.ChannelBindingMode

const (
	// ChannelBindingOff performs no channel binding.
	ChannelBindingOff = iauth.ChannelBindingOff
	// ChannelBindingWhenSupported rejects a client whose binding is wrong, and
	// a client that supports channel binding but sent none, while still
	// accepting clients that predate channel binding altogether. This is the
	// default.
	ChannelBindingWhenSupported = iauth.ChannelBindingWhenSupported
	// ChannelBindingRequired rejects every client that does not present the
	// correct binding.
	ChannelBindingRequired = iauth.ChannelBindingRequired
)

// WithChannelBinding binds each authentication to the TLS connection it
// arrived on (Extended Protection for Authentication). A client proves, inside
// its Kerberos or NTLM token, which server certificate it was talking to; an
// authentication captured on some other connection and relayed to this server
// carries the wrong proof and is refused.
//
// Without this option the provider uses ChannelBindingWhenSupported. Pass
// ChannelBindingOff to turn binding off, for instance when the server's
// tls.Config cannot meet what binding needs (see ConfigureServer).
//
// It needs ConfigureServer applied to the http.Server, and TLS that
// terminates in this process - behind a TLS-terminating proxy the client is
// bound to the proxy's certificate, not this server's. With binding on, a
// request for which the certificate is not known is refused, never
// authenticated unbound.
//
// Browsers on Windows send the binding, and so does this package's own
// NewNegotiateTransport on its default base transport. A client that
// authenticates through SSPI without supplying one is refused in both
// ChannelBindingWhenSupported and ChannelBindingRequired.
func WithChannelBinding(mode ChannelBindingMode) SSPIOption {
	return func(c *sspiConfig) {
		c.channelBinding = mode
	}
}

// SSPIProvider authenticates requests using Windows SSPI: Kerberos, and NTLM
// too when created WithNTLM.
// Create one with NewSSPIProvider, then register its Middleware method with
// your router's Use() method or wrap handlers manually.
type SSPIProvider struct {
	creds *sspi.Credentials
	// channelBinding is the mode the middleware enforces, which
	// ConfigureServer must prepare the server for.
	channelBinding ChannelBindingMode
	middleware     func(http.Handler) http.Handler
}

// NewSSPIProvider acquires the required Windows SSPI credentials and returns
// a provider whose Middleware method satisfies func(http.Handler) http.Handler.
// Credential acquisition happens once here so that any configuration error is
// surfaced at startup rather than on the first request.
func NewSSPIProvider(opts ...SSPIOption) (*SSPIProvider, error) {
	cfg := &sspiConfig{channelBinding: ChannelBindingWhenSupported}
	if err := applyOptions(cfg, opts); err != nil {
		return nil, err
	}
	srvOpts := iauth.ServerAuthOptions{AllowedDomains: cfg.allowedDomains, ChannelBinding: cfg.channelBinding, MaxPendingHandshakes: cfg.maxPending}
	// Checked before acquiring credentials, so this error path has nothing
	// to release.
	if err := srvOpts.Validate(); err != nil {
		return nil, err
	}

	serverCreds, err := sspi.AcquireCredentials("", "Negotiate", sspi.SECPKG_CRED_INBOUND, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to acquire credentials for SPNEGO: %w", err)
	}

	accepted := iauth.KerberosOnly
	if cfg.useNTLM {
		accepted = iauth.KerberosOrNTLM
	}
	mw := iauth.NegotiateAuthn(serverCreds, accepted, cfg.errHandlers, srvOpts)

	return &SSPIProvider{creds: serverCreds, channelBinding: cfg.channelBinding, middleware: mw}, nil
}

// Close releases the Windows SSPI credentials held by this provider.
// Call this on server shutdown.
func (p *SSPIProvider) Close() error {
	if p.creds == nil {
		return nil
	}
	return p.creds.Release()
}

// Middleware satisfies func(http.Handler) http.Handler and can be passed
// directly to any router's Use() method or used to wrap a handler manually:
//
//	router.Use(sspiProvider.Middleware)
//	handler := sspiProvider.Middleware(myHandler)
func (p *SSPIProvider) Middleware(next http.Handler) http.Handler {
	if p == nil || p.middleware == nil {
		panic("gwim: SSPIProvider must be created with NewSSPIProvider")
	}
	if next == nil {
		panic("gwim: SSPIProvider.Middleware called with a nil handler")
	}
	return p.middleware(next)
}

// --- LDAP Provider ---

type ldapConfig struct {
	address       string
	usersDN       string
	spn           string
	timeout       time.Duration
	ttl           time.Duration
	userAttrs     []string
	rejectUnknown bool
	maxLookups    int
	domains       []string
	errHandlers   AuthErrorHandlers
}

// Sentinel errors returned by LDAPProvider.Groups. Compare with errors.Is
// rather than by message; the underlying directory error is wrapped alongside
// and remains reachable through errors.Unwrap.
var (
	// ErrLDAPConnection reports that the directory could not be reached or the
	// service-account bind failed. The user's group membership is unknown.
	ErrLDAPConnection = iauth.ErrLDAPConnection

	// ErrLDAPLookup reports that the directory was reachable but the search
	// itself failed. The user's group membership is unknown.
	ErrLDAPLookup = iauth.ErrLDAPLookup

	// ErrUserNotFound reports that the directory answered and the account does
	// not exist, is disabled, or matched more than one entry. This is a
	// definitive answer rather than an outage, so it warrants a clean deny and
	// not a server error. It wraps ErrLDAPLookup.
	ErrUserNotFound = iauth.ErrUserNotFound
)

// LDAPOption configures an LDAPProvider.
type LDAPOption func(*ldapConfig)

// WithLDAPAddress sets the address of the LDAP server (host:port).
func WithLDAPAddress(addr string) LDAPOption {
	return func(c *ldapConfig) {
		c.address = addr
	}
}

// WithLDAPUsersDN sets the Distinguished Name under which users are searched.
func WithLDAPUsersDN(dn string) LDAPOption {
	return func(c *ldapConfig) {
		c.usersDN = dn
	}
}

// WithLDAPServiceAccountSPN sets the Service Principal Name of the account
// used to bind to the LDAP server via GSSAPI/Kerberos.
func WithLDAPServiceAccountSPN(spn string) LDAPOption {
	return func(c *ldapConfig) {
		c.spn = spn
	}
}

// WithLDAPTimeout sets the per-operation timeout applied to every LDAP call
// on each connection (searches, health-check probes, etc.).
// Zero or a negative value is treated as DefaultLdapTimeout. There is no
// way to disable the timeout: the concurrency cap (WithLDAPMaxConcurrentLookups)
// relies on every operation ending, or stuck lookups could hold every slot.
func WithLDAPTimeout(d time.Duration) LDAPOption {
	return func(c *ldapConfig) {
		if d <= 0 {
			d = DefaultLdapTimeout
		}
		c.timeout = d
	}
}

// WithLDAPConnectionTTL sets the maximum lifetime of a pooled LDAP connection.
// This prevents stale Kerberos tickets from causing failures on long-lived
// connections. Zero disables the TTL.
func WithLDAPConnectionTTL(d time.Duration) LDAPOption {
	return func(c *ldapConfig) {
		c.ttl = d
	}
}

// WithLDAPErrorHandlers overrides the default error-handling behaviour of the
// LDAP middleware. Any field left nil falls back to the built-in default.
func WithLDAPErrorHandlers(h AuthErrorHandlers) LDAPOption {
	return func(c *ldapConfig) {
		c.errHandlers = h
	}
}

// WithLDAPUserAttributes requests additional Active Directory attributes for
// the authenticated user - "mail" and "displayName", for example. They are
// read by the same directory search that resolves group membership, so there
// is no extra round trip, and are exposed through UserAttributes, UserAttribute
// and UserMail on the request context. Cache them into a session alongside
// groups with SetUserAttributes. An attribute that is unknown or has no value
// is simply absent from the result.
func WithLDAPUserAttributes(attrs ...string) LDAPOption {
	return func(c *ldapConfig) {
		c.userAttrs = append(c.userAttrs, attrs...)
	}
}

// WithLDAPRejectUnknownUsers makes the LDAP middleware refuse a user that the
// directory does not know under the users DN, has disabled, or finds ambiguous
// - 403 Forbidden by default, via AuthErrorHandlers.OnUserNotFound - instead of
// passing the request on with no groups.
//
// Authentication alone does not show that an account is still in good
// standing: a Kerberos ticket issued before an account was disabled keeps
// working until it expires. Use this option when the application treats every
// authenticated user as authorized rather than checking group membership.
//
// It only takes effect on requests where the middleware actually queries the
// directory. A request whose groups were restored with SetUserGroups skips the
// lookup, so a cached session is re-checked only when its cached groups expire.
// It does not change Groups, which always returns ErrUserNotFound for such a
// user.
func WithLDAPRejectUnknownUsers() LDAPOption {
	return func(c *ldapConfig) {
		c.rejectUnknown = true
	}
}

// WithLDAPMaxConcurrentLookups sets how many directory lookups - through
// Middleware and Groups together - may be in progress at once, which also
// bounds how many connections the provider opens to the directory. The default
// is DefaultLdapMaxConcurrentLookups. Zero or a negative value removes the cap.
//
// A lookup over the limit waits for a free slot. It gives up when its context
// ends: for Middleware that is when the client goes away, for Groups when the
// caller's ctx is done. Each lookup in progress is itself bounded by
// WithLDAPTimeout per operation, so the queue keeps moving even against a
// hung directory.
//
// The cap is a backstop against bursts, not a substitute for caching: without
// caching, every request costs at least two directory searches. Cache groups
// per session and restore them with SetUserGroups.
func WithLDAPMaxConcurrentLookups(n int) LDAPOption {
	return func(c *ldapConfig) {
		c.maxLookups = n
	}
}

// WithLDAPDomains names the domain whose accounts the directory holds, by both
// of the names clients report for it: the DNS name a Kerberos realm uses
// ("corp.example.com") and the NetBIOS name NTLM uses ("CORP"). Compared
// case-insensitively.
//
// The LDAP middleware looks users up by account name alone, so it checks the
// domain the user authenticated from first: a user of any other domain - a
// trusted domain, or a local account on the server - is treated as unknown to
// the directory (no groups, or refused under WithLDAPRejectUnknownUsers)
// instead of being given the groups of a same-named account of yours. Groups
// applies the same check to a domain-qualified username.
//
// Without this option the names are discovered from the directory on first
// use: the DNS name from the DC= components of the users DN, and the NetBIOS
// name from the domain's crossRef object. Set it when that discovery cannot
// work, or to skip it.
func WithLDAPDomains(domains ...string) LDAPOption {
	return func(c *ldapConfig) {
		c.domains = append(c.domains, domains...)
	}
}

// LDAPProvider enriches an authenticated request's context with the user's
// Active Directory group memberships, and with any attributes named by
// WithLDAPUserAttributes. Create one with NewLDAPProvider, then register its
// Middleware method with your router or wrap handlers manually. It must be
// placed after SSPIProvider in the middleware chain.
type LDAPProvider struct {
	lookup *iauth.GroupLookup
}

// Close drains the LDAP connection pool, closing all idle connections.
// Call this on server shutdown after the HTTP server has stopped accepting
// new requests.
func (p *LDAPProvider) Close() error {
	if p == nil || p.lookup == nil {
		return nil
	}
	return p.lookup.Close()
}

// NewLDAPProvider returns an LDAPProvider configured by the given options.
// LDAP connections are established lazily per request after initial validation.
func NewLDAPProvider(opts ...LDAPOption) (*LDAPProvider, error) {
	cfg := &ldapConfig{
		timeout:    DefaultLdapTimeout,
		ttl:        DefaultLdapTTL,
		maxLookups: DefaultLdapMaxConcurrentLookups,
	}
	if err := applyOptions(cfg, opts); err != nil {
		return nil, err
	}

	if cfg.address == "" {
		return nil, fmt.Errorf("gwim: LDAP address is required (use WithLDAPAddress)")
	}
	if cfg.usersDN == "" {
		return nil, fmt.Errorf("gwim: LDAP users DN is required (use WithLDAPUsersDN)")
	}
	if cfg.spn == "" {
		return nil, fmt.Errorf("gwim: LDAP service account SPN is required (use WithLDAPServiceAccountSPN)")
	}
	if cfg.ttl < 0 {
		return nil, fmt.Errorf("gwim: LDAP connection TTL must not be negative, got %v (zero disables it)", cfg.ttl)
	}
	// WithLDAPTimeout replaces a value that is not positive with the default,
	// so this guards the defaults themselves: the concurrency cap depends on
	// every operation ending.
	if cfg.timeout <= 0 {
		return nil, fmt.Errorf("gwim: LDAP timeout must be positive, got %v", cfg.timeout)
	}

	ldapServerInfo := iauth.LdapServerInfo{
		Address:              cfg.address,
		UsersDN:              cfg.usersDN,
		ServiceAccountSPN:    cfg.spn,
		Timeout:              cfg.timeout,
		ConnectionTTL:        cfg.ttl,
		UserAttributes:       cfg.userAttrs,
		RejectUnknownUsers:   cfg.rejectUnknown,
		MaxConcurrentLookups: cfg.maxLookups,
		Domains:              cfg.domains,
	}

	if err := iauth.ValidateLDAP(ldapServerInfo); err != nil {
		return nil, fmt.Errorf("failed to validate LDAP configuration: %w", err)
	}

	return &LDAPProvider{lookup: iauth.NewGroupLookup(ldapServerInfo, cfg.errHandlers)}, nil
}

// Middleware satisfies func(http.Handler) http.Handler and can be passed
// directly to any router's Use() method or used to wrap a handler manually:
//
//	router.Use(ldapProvider.Middleware)
//	handler := ldapProvider.Middleware(myHandler)
func (p *LDAPProvider) Middleware(next http.Handler) http.Handler {
	if p == nil || p.lookup == nil {
		panic("gwim: LDAPProvider must be created with NewLDAPProvider")
	}
	if next == nil {
		panic("gwim: LDAPProvider.Middleware called with a nil handler")
	}
	return p.lookup.Middleware(next)
}

// Groups returns the Active Directory group memberships of username as
// distinguished names, using the same pooled connections and service-account
// bind as Middleware. It is the lookup Middleware performs, made available to
// callers that have no request in hand — re-checking membership on a timer for
// a username recovered from a token, for example. username is normalized the
// same way the authentication middleware normalizes it (stripping a DOMAIN\
// prefix or @REALM suffix and lowercasing), so a token-derived username works
// the same here as it does through Middleware. As in Middleware, a username
// qualified with a domain other than the directory's (see WithLDAPDomains)
// yields ErrUserNotFound; pass the qualified name whenever you have it.
//
// A failure wraps one of ErrLDAPConnection, ErrLDAPLookup, or ErrUserNotFound;
// classify with errors.Is. The distinction matters: the first two mean the
// membership is unknown and the caller must decide whether to fail closed,
// while ErrUserNotFound is a definitive answer about a deleted, disabled, or
// ambiguous account.
//
// ctx bounds how long Groups waits, not the search itself. The underlying LDAP
// client applies its timeout per connection, so an in-flight search cannot be
// interrupted: when ctx is done first, Groups returns ctx.Err() promptly and
// the search runs to completion in the background, bounded by WithLDAPTimeout,
// after which its connection returns to the pool. The effective wait is
// min(ctx deadline, WithLDAPTimeout). The background lookup still checks ctx
// before starting any new expensive work of its own — dialing a replacement
// connection, or issuing another batch of group searches — so a burst of
// abandoned calls does not pile unbounded connections onto the directory.
func (p *LDAPProvider) Groups(ctx context.Context, username string) ([]string, error) {
	if p == nil || p.lookup == nil {
		return nil, fmt.Errorf("%w: LDAPProvider must be created with NewLDAPProvider", ErrLDAPConnection)
	}
	if ctx == nil {
		return nil, fmt.Errorf("gwim: LDAPProvider.Groups called with a nil context")
	}
	return p.lookup.Groups(ctx, username)
}

// GSSAPIClient is the client side of a SASL GSSAPI (Kerberos) bind made as the
// account this process runs as - the bind LDAPProvider performs on its own
// connections. Hand one to a protocol library to authenticate a connection you
// opened yourself; no password is involved. Its method set matches the
// GSSAPIClient interface of github.com/go-ldap/ldap/v3:
//
//	conn, err := ldap.DialURL("ldaps://dc01.corp.local:636")
//	...
//	state, _ := conn.TLSConnectionState()
//	client, err := gwim.NewGSSAPIClient(state)
//	...
//	err = conn.GSSAPIBind(client, "ldap/dc01.corp.local", "")
//
// A client serves one bind at a time and is not safe for concurrent use. The
// protocol library releases its resources when the bind ends, by calling
// DeleteSecContext; call that yourself only for a client you never bind with
// after InitSecContext has run.
type GSSAPIClient = iauth.GSSAPIClient

// NewGSSAPIClient returns a GSSAPIClient whose bind is tied to the TLS
// connection described by state: the tokens carry that connection's server
// certificate as a channel binding, so a server that enforces channel binding
// accepts them and they are useless on any other connection. Pass the state
// of the very connection the bind will be sent on.
//
// The client negotiates no SASL security layer and leaves protecting the
// session to TLS, so a state with no server certificate - a connection that
// is not TLS - is refused.
func NewGSSAPIClient(state tls.ConnectionState) (*GSSAPIClient, error) {
	return iauth.NewGSSAPIClient(state)
}

// --- Outbound authentication transports ---

type clientTransportConfig struct {
	base          http.RoundTripper
	ntlmFallback  bool
	allowedHosts  []string
	allowHTTP     bool
	requireMutual bool
}

// ClientTransportOption configures an outbound authentication transport.
type ClientTransportOption func(*clientTransportConfig)

// WithClientBaseTransport sets the RoundTripper that actually sends the
// authenticated requests, allowing custom TLS settings, timeouts or proxies.
// Defaults to http.DefaultTransport, or an NTLM-compatible transport when
// WithNTLMFallback is set (one connection per host, HTTP/2 disabled).
func WithClientBaseTransport(rt http.RoundTripper) ClientTransportOption {
	return func(c *clientTransportConfig) {
		c.base = rt
	}
}

// WithNTLMFallback enables NTLM-within-SPNEGO as a fallback when the server
// returns a bare 401 to the initial Kerberos attempt. This mirrors how
// browsers handle the Negotiate scheme: Kerberos is tried first, and NTLM is
// used when Kerberos fails or the SPN is unknown to the KDC.
//
// When this option is set, the default base transport is replaced with one
// that pins connections and disables HTTP/2, since NTLM binds its handshake
// state to the underlying TCP connection. Requests are also serialised so that
// two NTLM handshakes cannot interleave on the same connection.
func WithNTLMFallback() ClientTransportOption {
	return func(c *clientTransportConfig) {
		c.ntlmFallback = true
	}
}

// WithClientAllowedHosts names the hosts (without port) the transport may send
// credentials to, replacing the default of the host named in the SPN. Use it
// when the URL's host differs from the SPN's - an alias, a CNAME or an IP
// address - or when the SPN has no host component at all.
//
// A request to any other host, such as the target of a redirect, is still
// sent, but without credentials.
func WithClientAllowedHosts(hosts ...string) ClientTransportOption {
	return func(c *clientTransportConfig) {
		c.allowedHosts = append(c.allowedHosts, hosts...)
	}
}

// WithClientAllowInsecureHTTP permits authenticating over plain http://. By
// default credentials are only sent over https. Over http the tokens are
// visible to, and can be relayed by, anyone on the network path, so this is
// meant for local testing only.
func WithClientAllowInsecureHTTP() ClientTransportOption {
	return func(c *clientTransportConfig) {
		c.allowHTTP = true
	}
}

// WithClientRequireMutualAuth makes the transport reject any authenticated
// response from a server that did not prove its identity with Kerberos mutual
// authentication. The final response must carry the server's token, and that
// token must complete the security context with mutual authentication
// established; otherwise the request fails and the response is discarded.
//
// Without it, a response that carries no such token is accepted and the
// server's identity rests on TLS certificate validation alone. With it, a
// server that cannot authenticate itself - one that does not return the
// token, or one Negotiate settled on NTLM with - is refused.
//
// NTLM never authenticates the server, so this option cannot be combined
// with WithNTLMFallback: NewNegotiateTransport returns an error.
func WithClientRequireMutualAuth() ClientTransportOption {
	return func(c *clientTransportConfig) {
		c.requireMutual = true
	}
}

// ntlmCompatibleTransport returns a transport suitable for NTLM-within-SPNEGO:
// a single connection per host with HTTP/2 disabled. NTLM binds its
// half-finished handshake to the TCP connection the challenge arrived on, so
// both legs must travel the same one.
func ntlmCompatibleTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxConnsPerHost = 1
	t.MaxIdleConnsPerHost = 1
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	return t
}

// NewNegotiateTransport returns an http.RoundTripper that authenticates every
// outbound request to spn with Kerberos (SPNEGO), using the calling process's
// own Windows credentials — for a service, the identity of the account it runs
// under. No keytab or stored password is involved and no user is impersonated,
// so every request reaches the target as the service account itself.
//
// spn is the target's Service Principal Name, e.g. "HTTP/api.example.local".
//
// Credentials are only sent to the host named in spn, and only over https. A
// request to any other host - the target of a redirect, for instance - or over
// plain http is passed to the base transport unauthenticated. Widen that with
// WithClientAllowedHosts and WithClientAllowInsecureHTTP. An spn with no host
// component is rejected unless WithClientAllowedHosts names the hosts.
//
// Every handshake requests Kerberos mutual authentication. If the server
// returns a mutual authentication token it is verified and a failure aborts
// the request. A response without one is accepted, so the server's identity
// rests on TLS certificate validation; do not disable it. Pass
// WithClientRequireMutualAuth to refuse such responses instead.
//
// Over https each authentication is bound to the TLS connection it is sent on
// (channel binding), which servers enforcing Extended Protection for
// Authentication require and which keeps the token from being relayed over
// another connection. The Kerberos token is bound only when the base transport
// is an *http.Transport - the default, or one passed to
// WithClientBaseTransport. Behind any other RoundTripper it is sent unbound.
//
// Pass WithNTLMFallback to also attempt NTLM-within-SPNEGO when the server
// rejects Kerberos with a bare 401. This matches browser behaviour and is
// useful when the SPN may not be registered or Kerberos is unavailable.
//
// The returned io.Closer releases the Windows SSPI credentials; call it on
// shutdown once the last request has completed. Credentials are acquired here
// rather than lazily so that a misconfigured service account surfaces at
// startup instead of on the first request.
//
// Use it as the Transport of an http.Client:
//
//	rt, closer, err := gwim.NewNegotiateTransport("HTTP/api.example.local")
//	if err != nil {
//		return err
//	}
//	defer closer.Close()
//	client := &http.Client{Transport: rt, Timeout: 15 * time.Second}
//
// Requests with a body should be built with http.NewRequest and a
// *bytes.Reader, *bytes.Buffer or *strings.Reader so that the body can be
// replayed if the server requires more than one negotiation leg.
func NewNegotiateTransport(spn string, opts ...ClientTransportOption) (http.RoundTripper, io.Closer, error) {
	cfg := &clientTransportConfig{}
	if err := applyOptions(cfg, opts); err != nil {
		return nil, nil, err
	}

	if cfg.base == nil && cfg.ntlmFallback {
		cfg.base = ntlmCompatibleTransport()
	}

	transport, err := iauth.NewNegotiateTransport(spn, iauth.ClientConfig{
		NTLMFallback:      cfg.ntlmFallback,
		Base:              cfg.base,
		AllowedHosts:      cfg.allowedHosts,
		AllowInsecureHTTP: cfg.allowHTTP,
		RequireMutualAuth: cfg.requireMutual,
	})
	if err != nil {
		return nil, nil, err
	}
	return transport, transport, nil
}

// --- TLS certificate helpers ---

// CertStore identifies which Windows certificate store to search.
// Use CertStoreLocalMachine or CertStoreCurrentUser.
type CertStore = icert.CertStore

const (
	// CertStoreLocalMachine searches the LocalMachine certificate store (default).
	CertStoreLocalMachine CertStore = icert.StoreLocalMachine
	// CertStoreCurrentUser searches the CurrentUser certificate store.
	CertStoreCurrentUser CertStore = icert.StoreCurrentUser

	// DefaultRefreshThreshold is the window before certificate expiry at which
	// GetCertificateFunc triggers a background refresh. Pass this value to
	// GetCertificateFunc when you do not need a custom refresh window.
	DefaultRefreshThreshold = 7 * 24 * time.Hour

	// DefaultRetryInterval is the minimum time between background refresh
	// attempts. If a refresh fails (e.g. the renewed certificate is not yet in
	// the store), subsequent requests within the refresh window are served from
	// the cache without spawning new goroutines until this interval elapses.
	DefaultRetryInterval = 5 * time.Minute

	// DefaultLdapTimeout is the per-operation timeout applied to every LDAP
	// call (searches, health-check probes, etc.). In a corporate Active
	// Directory environment LDAP round-trips are typically sub-100 ms; five
	// seconds is generous while still failing fast against a hung server.
	DefaultLdapTimeout = 5 * time.Second

	// DefaultLdapMaxConcurrentLookups is the default cap on directory lookups
	// in progress at once. See WithLDAPMaxConcurrentLookups.
	DefaultLdapMaxConcurrentLookups = 32

	// DefaultLdapTTL is the default maximum lifetime for a pooled LDAP connection.
	// In Active Directory, Kerberos tickets typically expire after 10 hours.
	// Rotating connections every 1 hour ensures they never encounter an expired ticket.
	DefaultLdapTTL = 1 * time.Hour
)

// GetCertificateFunc fetches the named certificate from the Windows store
// immediately — surfacing any configuration error at startup rather than on
// the first TLS handshake — and returns a tls.Config.GetCertificate callback
// that transparently refreshes the certificate in a background goroutine when
// it is within refreshThreshold of expiry, enabling zero-downtime rotation.
// Pass DefaultRefreshThreshold for the standard 7-day window.
//
// The store lookup is the substring, first-match search described on
// GetWin32Cert; prefer GetCertificateFuncExact. Rotation depends on the lookup
// finding the renewed certificate, so remove the superseded one from the store
// once the renewal is in place.
//
// retryInterval is the minimum time between background refresh attempts. If
// the store is temporarily unavailable (e.g. the renewed certificate has not
// been deployed yet), requests that arrive within the refresh window would
// otherwise each spawn a new goroutine. retryInterval rate-limits that
// behaviour so that at most one attempt runs per interval.
// Pass DefaultRetryInterval for the standard 5-minute window.
//
// The returned io.Closer releases the Windows store handles for the
// currently-cached certificate. Call it after http.Server.Shutdown returns
// to ensure all active connections have already finished.
func GetCertificateFunc(certSubject string, store CertStore, refreshThreshold, retryInterval time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), io.Closer, error) {
	return icert.GetCertificateFunc(certSubject, store, refreshThreshold, retryInterval)
}

// CertificateSource holds a TLS certificate retrieved from the Windows store.
// Call Close when the certificate is no longer needed (e.g. on server shutdown).
type CertificateSource = icert.CertificateSource

// GetWin32Cert retrieves a certificate from the Windows certificate store by
// Common Name and returns a CertificateSource.
//
// The store is searched with a case-insensitive substring match on the whole
// subject, and the first certificate found is used: "localhost" also matches a
// certificate issued to "notlocalhost.example", and when a renewed certificate
// sits beside the one it replaces, either may be picked. The certificate must
// still pass validation, so this is a wrong-certificate risk rather than an
// untrusted-certificate one. Prefer GetWin32CertExact, and keep only one
// matching certificate in the store. The certificate is validated
// before being returned: it must not be expired and must carry the
// ExtKeyUsageServerAuth extended key usage.
//
// The caller must call Close on the returned CertificateSource when it is no
// longer needed to release Windows store handles.
//
// For servers that need zero-downtime certificate rotation, use
// GetCertificateFunc instead.
func GetWin32Cert(subject string, store CertStore) (*CertificateSource, error) {
	return icert.GetWin32Cert(subject, store)
}

// GetWin32CertExact finds a certificate by exact name: subject must be the
// certificate's common name or one of its DNS names, compared in full and
// case-insensitively. Every certificate in the store is considered, so a
// certificate with no subject that carries its names only as subject
// alternative names is found, and one whose subject merely contains the name
// is ignored.
//
// When several certificates carry the name - a renewed certificate beside the
// one it replaces - the one that expires last is used; if it does not pass
// validation or its private key cannot be reached, the next is tried.
// The certificate is validated and must be closed as described on
// GetWin32Cert.
func GetWin32CertExact(subject string, store CertStore) (*CertificateSource, error) {
	return icert.GetWin32CertExact(subject, store)
}

// GetCertificateFuncExact is GetCertificateFunc with the exact name lookup
// described on GetWin32CertExact, used for the initial fetch and for every
// background refresh. A refresh picks up a renewed certificate as soon as it
// is in the store, even while the old one is still there. A refresh that
// finds no usable certificate of that name is discarded and the cached
// certificate keeps being served.
func GetCertificateFuncExact(certSubject string, store CertStore, refreshThreshold, retryInterval time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), io.Closer, error) {
	return icert.GetCertificateFuncExact(certSubject, store, refreshThreshold, retryInterval)
}

// --- Server configuration ---

// ConfigureServer prepares server to carry the authentication middleware of
// p. It is required: every server that serves an SSPIProvider's middleware
// must be passed to ConfigureServer, after server.TLSConfig is set and
// before the server starts. A request that arrives on a server ConfigureServer
// did not prepare is refused on every path, the first challenge included,
// through AuthErrorHandlers.OnServerNotConfigured with an error wrapping
// ErrServerNotConfigured.
//
// It gives every connection a unique ID. NTLM needs it on every login, to
// tie its two legs to the connection they began on; Kerberos needs it when
// SSPI does not finish a Negotiate exchange in one leg. Without it a client
// would fail only intermittently, which is why it is not left optional.
//
// The middleware authenticates only over TLS: a request that arrives over
// plain HTTP is refused, before any challenge is sent, through
// AuthErrorHandlers.OnTLSRequired with ErrTLSRequired. TLS must terminate in
// this process; behind a TLS-terminating proxy every request is refused.
// To send plain-HTTP visitors to the HTTPS address, serve port 80 from a
// separate http.Server that only redirects and carries no middleware.
//
// Unless p was created WithChannelBinding(ChannelBindingOff), ConfigureServer
// also records, for every TLS connection, the certificate the server
// presented, which channel binding is checked against. server.TLSConfig must
// then be set, and use GetCertificate or exactly one entry in Certificates;
// GetConfigForClient is not supported, nor is passing the certificate only
// as files to ListenAndServeTLS or ServeTLS. TLSConfig.GetCertificate
// is wrapped, and TLS session resumption is switched off on that config,
// because a resumed handshake presents no certificate to record: every new
// connection does a full handshake.
//
// server.ConnContext and server.ConnState are wrapped, so any callbacks
// already set keep working; set them before calling ConfigureServer. The
// ConnState hook drops a login a client left half finished as soon as its
// connection closes. A ConnState callback assigned after ConfigureServer must
// call the one it replaces; otherwise such logins are dropped only when they
// expire.
// If one server carries the middleware of several providers, pass the one
// with channel binding on, if any.
func ConfigureServer(server *http.Server, p *SSPIProvider) error {
	if p == nil || p.middleware == nil {
		return errors.New("gwim: ConfigureServer needs an SSPIProvider created with NewSSPIProvider")
	}
	return iauth.ConfigureServer(server, p.channelBinding)
}
