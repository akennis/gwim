// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/akennis/gwim/internal/contract"
	"github.com/go-ldap/ldap/v3"
)

// Sentinel errors returned by the group-lookup path. Callers classify a failure
// with errors.Is instead of inspecting its message; the concrete error from the
// directory is wrapped alongside the sentinel and stays available.
var (
	// ErrLDAPConnection reports that the directory could not be reached or the
	// service-account bind failed. The user's group membership is unknown.
	ErrLDAPConnection = errors.New("ldap: connection failed")

	// ErrLDAPLookup reports that the directory was reachable but the search
	// itself failed. The user's group membership is unknown.
	ErrLDAPLookup = errors.New("ldap: lookup failed")

	// ErrUserNotFound reports that the directory answered and the account does
	// not exist, is disabled, or resolves ambiguously. Unlike the other two this
	// is a definitive answer rather than an outage, so callers should treat it as
	// a clean deny and not as a server error. It wraps ErrLDAPLookup, so code
	// that only separates connection failures from lookup failures still works.
	ErrUserNotFound = fmt.Errorf("%w: user not found", ErrLDAPLookup)
)

// ldapPoolSize is the number of idle LDAP connections kept per GroupLookup.
const ldapPoolSize = 10

type ldapPool chan pooledLdapClient

func (p ldapPool) Close() error {
	var errs []error
	for {
		select {
		case pc := <-p:
			if err := pc.client.Close(); err != nil {
				errs = append(errs, err)
			}
		default:
			return errors.Join(errs...)
		}
	}
}

type LdapServerInfo struct {
	Address           string
	UsersDN           string
	ServiceAccountSPN string
	// Timeout is the per-operation timeout applied to every LDAP call on the
	// connection (searches, health-check probes, etc.). Zero means no timeout;
	// the public WithLDAPTimeout never passes zero, because the concurrency
	// cap relies on every operation being bounded.
	Timeout time.Duration
	// ConnectionTTL is the maximum lifetime of a pooled connection. Zero means no TTL.
	ConnectionTTL time.Duration
	// UserAttributes names additional Active Directory attributes to read for
	// the authenticated user - "mail" and "displayName", for example. They are
	// fetched by the same user-entry search that group resolution already
	// performs, so requesting them costs no extra round trip. The values are
	// surfaced on the request context under ContextKeyUserAttributes, keyed by
	// a lower-cased attribute name. distinguishedName is always read and need
	// not be listed here.
	UserAttributes []string
	// RejectUnknownUsers makes the middleware refuse a user the directory does
	// not know, has disabled, or finds ambiguous, instead of passing the
	// request on with an empty group set. It does not affect Groups, which
	// always reports such a user as ErrUserNotFound.
	RejectUnknownUsers bool
	// MaxConcurrentLookups caps how many lookups may be in progress at once,
	// and with it how many connections can be open to the directory. Further
	// lookups wait for a free slot until their context ends. Zero or less
	// means no cap.
	MaxConcurrentLookups int
	// Domains names the domain whose accounts this directory holds, by every
	// name a client may report for it - the DNS name a Kerberos realm uses and
	// the NetBIOS name NTLM uses - compared case-insensitively. A user who
	// authenticated from any other domain is treated as unknown to the
	// directory rather than matched by bare name to a same-named account here.
	// Empty means discover them: the DNS name from the DC= components of
	// UsersDN, the NetBIOS name from the domain's crossRef object in the
	// configuration partition, read once on first use.
	Domains []string
}

// userDirectory is the directory data resolved for one authenticated user: the
// group memberships as distinguished names, and the attributes requested via
// LdapServerInfo.UserAttributes keyed by a lower-cased name. An attribute the
// directory held no value for is simply absent from the map; the map itself is
// non-nil whenever the lookup reached the user entry.
type userDirectory struct {
	groups     []string
	attributes map[string][]string
}

// extraUserAttributes returns the caller-requested attribute names to add to
// the user-entry search, trimmed and de-duplicated and with distinguishedName
// (always requested) removed.
func extraUserAttributes(names []string) []string {
	seen := map[string]bool{"distinguishedname": true}
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, name)
	}
	if contract.Expensive {
		once := make(map[string]bool, len(out))
		for _, name := range out {
			key := strings.ToLower(name)
			contract.Ensuref(name != "" && name == strings.TrimSpace(name), "attribute name %q is blank or untrimmed", name)
			contract.Ensuref(key != "distinguishedname" && !once[key], "attribute %q requested twice", name)
			once[key] = true
		}
	}
	return out
}

// ldapClient defines the subset of ldap.Conn methods used by this package,
// allowing for easier mocking in tests.
type ldapClient interface {
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
	Close() error
	TLSConnectionState() (tls.ConnectionState, bool)
	GSSAPIBind(client ldap.GSSAPIClient, target, password string) error
}

// ldapWrapper wraps a *ldap.Conn to implement the LdapClient interface.
type ldapWrapper struct {
	*ldap.Conn
}

func connect(l LdapServerInfo) (ldapClient, error) {
	if len(l.Address) == 0 {
		return nil, fmt.Errorf("ldap address not specified")
	}

	host, _, err := net.SplitHostPort(l.Address)
	if err != nil {
		return nil, fmt.Errorf("failed to parse LDAP address: %w", err)
	}

	// The tls.Config is intentionally left with a nil RootCAs. As of Go 1.18,
	// Certificate.Verify uses platform APIs to verify certificates when the
	// Roots field is nil. On Windows, this prompts the crypto/x509 package
	// to load the trusted root certificates directly from the Windows system
	// certificate store. This ensures that the LDAP server's certificate is
	// validated against the CAs trusted by the host OS, which is the idiomatic
	// way to prevent Man-in-the-Middle (MITM) attacks on Windows.
	// For more details, see the crypto/x509 section of the Go 1.18 release notes:
	// https://go.dev/doc/go1.18#crypto/x509
	tlsConfig := &tls.Config{
		ServerName: host,
	}

	ldapURL := "ldaps://" + l.Address
	conn, err := ldap.DialURL(ldapURL, ldap.DialWithTLSConfig(tlsConfig))
	if err != nil {
		return nil, err
	}
	if l.Timeout > 0 {
		conn.SetTimeout(l.Timeout)
	}

	// The connection is always TLS here, so the state is always present; the
	// client refuses a state with no server certificate to bind to.
	state, _ := conn.TLSConnectionState()
	client, err := NewGSSAPIClient(state)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	err = conn.GSSAPIBind(client, l.ServiceAccountSPN, "")
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("LDAP GSSAPI Bind failed: %v", err)
	}
	return &ldapWrapper{conn}, nil
}

// createChannelBindings builds the GSS channel bindings structure carrying the
// "tls-server-end-point" binding for cert (RFC 5929 section 4.1): a hash of
// the certificate using the hash of its own signature algorithm, except that
// MD5 and SHA-1 are replaced by SHA-256.
func createChannelBindings(cert *x509.Certificate) ([]byte, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return nil, errors.New("gwim: channel bindings need a parsed certificate with its DER encoding")
	}
	var digest []byte
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h := sha512.Sum384(cert.Raw)
		digest = h[:]
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h := sha512.Sum512(cert.Raw)
		digest = h[:]
	default:
		h := sha256.Sum256(cert.Raw)
		digest = h[:]
	}
	appData := append([]byte("tls-server-end-point:"), digest...)

	hdr := gssChannelBindings{
		ApplicationDataLen:    uint32(len(appData)),
		ApplicationDataOffset: uint32(binary.Size(gssChannelBindings{})),
	}

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, hdr); err != nil {
		return nil, fmt.Errorf("failed to write GSS channel bindings header: %w", err)
	}
	buf.Write(appData)
	out := buf.Bytes()

	// RFC 5929 hashes are SHA-256, -384 or -512, and the structure is the
	// fixed header followed directly by the application data it points at.
	contract.Ensuref(len(digest) == sha256.Size || len(digest) == sha512.Size384 || len(digest) == sha512.Size,
		"tls-server-end-point digest is %d bytes", len(digest))
	contract.Ensuref(len(out) == int(hdr.ApplicationDataOffset)+len(appData),
		"channel bindings are %d bytes, want header %d + data %d", len(out), hdr.ApplicationDataOffset, len(appData))
	contract.Ensure(bytes.Equal(out[hdr.ApplicationDataOffset:], appData), "channel bindings data is not where the header says")
	return out, nil
}

func getUserDirectory(ctx context.Context, ldapServiceConn ldapClient, info LdapServerInfo, username string) (userDirectory, error) {
	contract.Require(ldapServiceConn != nil, "getUserDirectory needs a connection")
	contract.Require(username != "", "getUserDirectory needs a username")
	dir, err := searchUserDirectory(ctx, ldapServiceConn, info, username)
	// Success always reports both, empty rather than nil, so a caller can
	// tell "looked up, nothing found" from "never looked up".
	contract.Ensure(err != nil || (dir.groups != nil && dir.attributes != nil), "successful lookup returned a nil group set or attribute map")
	contract.Ensure(err == nil || (dir.groups == nil && dir.attributes == nil), "failed lookup returned directory data")
	if contract.Expensive && err == nil {
		for key := range dir.attributes {
			contract.Ensuref(key == strings.ToLower(key), "attribute key %q is not lower-cased", key)
		}
	}
	return dir, err
}

// searchUserDirectory is the unchecked body of getUserDirectory.
func searchUserDirectory(ctx context.Context, ldapServiceConn ldapClient, info LdapServerInfo, username string) (userDirectory, error) {
	ldapUsersDN := info.UsersDN

	// First, get the user's distinguished name (DN), plus any additional
	// attributes the caller asked for - they ride along on this one search.
	extraAttrs := extraUserAttributes(info.UserAttributes)
	userSearchRequest := ldap.NewSearchRequest(
		ldapUsersDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		// Find the active user by their sAMAccountName.
		fmt.Sprintf("(&(sAMAccountName=%s)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", ldap.EscapeFilter(username)),
		append([]string{"distinguishedName"}, extraAttrs...),
		nil,
	)
	userSearchResult, err := ldapServiceConn.Search(userSearchRequest)
	if err != nil {
		return userDirectory{}, fmt.Errorf("user search failed for %q: %w", username, err)
	}
	if len(userSearchResult.Entries) != 1 {
		// Zero entries means no such account, or one disabled by the
		// userAccountControl clause in the filter above. More than one means an
		// ambiguous sAMAccountName. Neither yields a group set worth trusting,
		// so both are a definitive deny rather than an empty membership.
		return userDirectory{}, fmt.Errorf("%w: %d entries matched %q", ErrUserNotFound, len(userSearchResult.Entries), username)
	}
	userEntry := userSearchResult.Entries[0]
	userDN := userEntry.DN
	if userDN == "" {
		return userDirectory{}, fmt.Errorf("%w: empty distinguishedName for %q", ErrUserNotFound, username)
	}

	// The user entry is in hand; pull the requested attributes off it now so
	// every return below carries them, group lookup outcome notwithstanding.
	// Match the directory's returned names case-insensitively - a caller may
	// ask for "Mail" and get back "mail".
	attributes := make(map[string][]string, len(extraAttrs))
	if len(extraAttrs) > 0 {
		wanted := make(map[string]bool, len(extraAttrs))
		for _, name := range extraAttrs {
			wanted[strings.ToLower(name)] = true
		}
		for _, attr := range userEntry.Attributes {
			key := strings.ToLower(attr.Name)
			if wanted[key] && len(attr.Values) > 0 {
				attributes[key] = attr.Values
			}
		}
	}

	// Now get the tokenGroups attribute for the user.
	tokenGroupsSearchRequest := ldap.NewSearchRequest(
		userDN,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", // any object
		[]string{"tokenGroups"},
		nil,
	)
	tokenGroupsSearchResult, err := ldapServiceConn.Search(tokenGroupsSearchRequest)
	if err != nil {
		// This can fail if the constructed attribute is not available.
		// The error from AD is "00002120: SvcErr: DSID-03140594, problem 5012 (DIR_ERROR), data 0"
		return userDirectory{}, fmt.Errorf("user search for tokenGroups failed for user DN %q: %w", userDN, err)
	}
	if len(tokenGroupsSearchResult.Entries) != 1 {
		return userDirectory{groups: []string{}, attributes: attributes}, nil
	}

	groupSidsBytes := tokenGroupsSearchResult.Entries[0].GetRawAttributeValues("tokenGroups")
	if len(groupSidsBytes) == 0 {
		return userDirectory{groups: []string{}, attributes: attributes}, nil
	}

	// The UserDN might be scoped to an OU (e.g., OU=users,DC=example,DC=com).
	// To find all groups, we should search from the directory root (e.g., DC=example,DC=com).
	// We can derive this root by extracting the DC components from the provided UsersDN.
	rootDN := domainRootDN(ldapUsersDN)
	if rootDN == "" {
		// As a fallback, use the original UsersDN if no DC components were found.
		rootDN = ldapUsersDN
	}

	// Search for groups in batches to avoid exceeding the LDAP server's
	// maximum filter size, which can be hit by users with many group memberships.
	const sidBatchSize = 100
	var groups []string
	for i := 0; i < len(groupSidsBytes); i += sidBatchSize {
		// A caller that has already given up is not worth another batch of
		// directory load; bail before issuing it rather than after.
		if err := ctx.Err(); err != nil {
			return userDirectory{}, err
		}
		end := i + sidBatchSize
		if end > len(groupSidsBytes) {
			end = len(groupSidsBytes)
		}

		var filterBuilder strings.Builder
		filterBuilder.WriteString("(|")
		for _, sidBytes := range groupSidsBytes[i:end] {
			// The SID needs to be escaped for the filter.
			filterBuilder.WriteString("(objectSid=")
			for _, b := range sidBytes {
				filterBuilder.WriteString(fmt.Sprintf("\\%02x", b))
			}
			filterBuilder.WriteString(")")
		}
		filterBuilder.WriteString(")")

		groupSearchRequest := ldap.NewSearchRequest(
			rootDN, // Search from the derived root DN to find all groups.
			ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
			filterBuilder.String(),
			// We want the distinguished names (DNs) of the groups.
			[]string{"dn"},
			nil,
		)
		groupSearchResult, err := ldapServiceConn.Search(groupSearchRequest)
		if err != nil {
			return userDirectory{}, fmt.Errorf("group search by SID failed for user %q: %w", username, err)
		}
		for _, entry := range groupSearchResult.Entries {
			groups = append(groups, entry.DN)
		}
	}

	if len(groups) == 0 {
		groups = []string{}
	}
	return userDirectory{groups: groups, attributes: attributes}, nil
}

// domainRootDN returns the DC= components of dn, lower-cased - the naming
// context of the domain an entry belongs to, such as dc=example,dc=com - or ""
// when dn has none.
func domainRootDN(dn string) string {
	var dcParts []string
	for _, part := range strings.Split(strings.ToLower(dn), ",") {
		if part = strings.TrimSpace(part); strings.HasPrefix(part, "dc=") {
			dcParts = append(dcParts, part)
		}
	}
	return strings.Join(dcParts, ",")
}

// dnsNameOfRootDN turns a domain naming context such as dc=example,dc=com into
// its DNS name, example.com.
func dnsNameOfRootDN(rootDN string) string {
	labels := strings.Split(rootDN, ",")
	for i, l := range labels {
		labels[i] = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "dc="))
	}
	return strings.Join(labels, ".")
}

// domainSet lower-cases and trims names into a set, dropping blanks. It
// returns nil when no name is left.
func domainSet(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			set[n] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	if contract.Expensive {
		for n := range set {
			contract.Ensuref(n != "" && n == strings.ToLower(strings.TrimSpace(n)), "domain %q is not normalised", n)
		}
	}
	return set
}

// discoverDomains asks the directory for the names of the domain that holds
// usersDN: its DNS name, and the NetBIOS name recorded on the domain's crossRef
// object under CN=Partitions in the configuration partition.
func discoverDomains(conn ldapClient, usersDN string) (map[string]bool, error) {
	rootDN := domainRootDN(usersDN)
	if rootDN == "" {
		return nil, fmt.Errorf("cannot tell which domain users DN %q belongs to; name it with LdapServerInfo.Domains", usersDN)
	}
	rootDSE, err := conn.Search(ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"configurationNamingContext"}, nil,
	))
	if err != nil {
		return nil, fmt.Errorf("reading RootDSE to find the domain's NetBIOS name: %w", err)
	}
	var configNC string
	if len(rootDSE.Entries) == 1 {
		configNC = rootDSE.Entries[0].GetAttributeValue("configurationNamingContext")
	}
	if configNC == "" {
		return nil, errors.New("RootDSE has no configurationNamingContext; name the domain with LdapServerInfo.Domains")
	}
	partitions, err := conn.Search(ldap.NewSearchRequest(
		"CN=Partitions,"+configNC, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=crossRef)(nCName=%s))", ldap.EscapeFilter(rootDN)),
		[]string{"nETBIOSName", "dnsRoot"}, nil,
	))
	if err != nil {
		return nil, fmt.Errorf("reading the crossRef of %q: %w", rootDN, err)
	}
	names := []string{dnsNameOfRootDN(rootDN)}
	netbios := false
	for _, e := range partitions.Entries {
		if n := e.GetAttributeValue("nETBIOSName"); n != "" {
			names = append(names, n)
			netbios = true
		}
		names = append(names, e.GetAttributeValues("dnsRoot")...)
	}
	if !netbios {
		return nil, fmt.Errorf("no NetBIOS name found for %q; name the domain with LdapServerInfo.Domains", rootDN)
	}
	return domainSet(names), nil
}

// ldapConnector defines a function type for creating an LDAP connection.
type ldapConnector func(l LdapServerInfo) (ldapClient, error)

// currentLdapConnector is the function used to connect to LDAP, can be overridden for testing.
var currentLdapConnector ldapConnector = connect

type pooledLdapClient struct {
	client    ldapClient
	createdAt time.Time
}

// ValidateLDAP performs a lightweight connection and search against the LDAP
// server to verify that the configuration is valid and the server is reachable.
func ValidateLDAP(l LdapServerInfo) error {
	client, err := currentLdapConnector(l)
	if err != nil {
		return err
	}
	defer client.Close()

	// Perform a RootDSE search as a lightweight connectivity check.
	searchRequest := ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"dn"}, nil,
	)
	sr, err := client.Search(searchRequest)
	if err != nil {
		return err
	}
	if len(sr.Entries) == 0 {
		return fmt.Errorf("LDAP validation failed: no entries returned for RootDSE search")
	}
	return nil
}

// GroupLookup owns a pool of LDAP connections and resolves a user's Active
// Directory group memberships two ways: as HTTP middleware that enriches an
// authenticated request's context, and as a synchronous Groups call for callers
// outside a request — a periodic re-check behind a cache, for instance.
type GroupLookup struct {
	info LdapServerInfo
	opts AuthErrorHandlers
	pool ldapPool

	// sem holds one token per lookup in progress, capping them at
	// info.MaxConcurrentLookups. nil means no cap.
	sem chan struct{}

	// mu guards closed and serializes it against put, so a connection
	// returned by a lookup that is still in flight when Close runs can never
	// be pushed into the pool after Close has finished draining it — which
	// would otherwise leak that connection for good.
	mu     sync.Mutex
	closed bool

	// domains holds the lower-cased names of the domain the directory serves:
	// info.Domains, or what discoverDomains found. nil until known. domMu
	// guards it and makes concurrent first lookups discover it only once.
	domMu   sync.Mutex
	domains map[string]bool
}

// NewGroupLookup returns a GroupLookup for the given directory. Connections are
// dialed lazily; nothing contacts the directory until the first lookup.
func NewGroupLookup(info LdapServerInfo, opts AuthErrorHandlers) *GroupLookup {
	opts.ApplyGeneralError()
	g := &GroupLookup{info: info, opts: opts, pool: make(ldapPool, ldapPoolSize), domains: domainSet(info.Domains)}
	if info.MaxConcurrentLookups > 0 {
		g.sem = make(chan struct{}, info.MaxConcurrentLookups)
	}
	return g
}

// Close drains the connection pool, closing every idle connection, and marks
// the pool closed so any lookup still in flight closes its connection instead
// of returning it to the pool once it finishes.
func (g *GroupLookup) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	err := g.pool.Close()
	// put holds mu too, so nothing can refill the pool after the drain.
	contract.Ensuref(len(g.pool) == 0, "%d connections left in the pool after Close", len(g.pool))
	return err
}

// put returns conn to the pool, closing it instead when the pool has already
// been closed or is already full.
func (g *GroupLookup) put(conn ldapClient, createdAt time.Time) {
	contract.Require(conn != nil, "put needs a connection")
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		conn.Close()
		return
	}
	select {
	case g.pool <- pooledLdapClient{client: conn, createdAt: createdAt}:
	default:
		conn.Close()
	}
}

// directory resolves username's group memberships and requested attributes on
// a connection taken from the pool, returning that connection to the pool when
// it is still usable.
//
// A lookup that fails on a pooled connection is assumed to have hit a stale
// one, so the connection is closed and the lookup retried exactly once on a
// freshly dialed connection. A connection that was freshly dialed to begin
// with (the pool was empty) is never stale, so its failures are not retried —
// retrying it would only double the latency and directory load for a
// legitimate failure. ErrUserNotFound is a definitive answer from a healthy
// connection either way and is returned without a retry.
//
// ctx is checked before dialing a new connection and before each batch of
// group lookups, so a caller that has already given up does not cause this
// background lookup to keep piling connections and searches onto the
// directory.
//
// When MaxConcurrentLookups is set, the lookup first waits for a free slot.
// Without that, every lookup that finds the pool empty dials its own
// connection and binds, so a burst of requests becomes an equal burst of TLS
// handshakes and Kerberos binds against the directory. A caller whose ctx ends
// while it waits gets ctx.Err() and never touches the directory.
//
// domain is the domain the user authenticated from, lower-cased, or "" when it
// is not known. A user from a domain other than the directory's is reported as
// ErrUserNotFound without searching for the name: the same-named account here
// is somebody else.
//
// Every error wraps ErrLDAPConnection or ErrLDAPLookup, or is ctx.Err().
func (g *GroupLookup) directory(ctx context.Context, domain, username string) (userDirectory, error) {
	contract.Require(username != "", "directory needs a username")
	contract.Require(domain == strings.ToLower(domain), "directory needs a lower-cased domain")
	dir, err := g.pooledDirectory(ctx, domain, username)
	if err != nil {
		contract.Ensuref(errors.Is(err, ErrLDAPConnection) || errors.Is(err, ErrLDAPLookup) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded),
			"directory returned an unclassified error: %v", err)
	}
	contract.Ensure(err != nil || dir.groups != nil, "successful directory lookup returned a nil group set")
	return dir, err
}

// pooledDirectory is the unchecked body of directory.
func (g *GroupLookup) pooledDirectory(ctx context.Context, domain, username string) (dir userDirectory, err error) {
	if domain != "" {
		g.domMu.Lock()
		known := g.domains
		g.domMu.Unlock()
		if known != nil && !known[domain] {
			return userDirectory{}, foreignDomainError(domain, username)
		}
	}
	if g.sem != nil {
		select {
		case g.sem <- struct{}{}:
		case <-ctx.Done():
			return userDirectory{}, ctx.Err()
		}
		defer func() { <-g.sem }()
	}

	var conn ldapClient
	var createdAt time.Time
	fromPool := false

	// Try to get a connection from the pool.
	select {
	case pooled := <-g.pool:
		conn = pooled.client
		createdAt = pooled.createdAt
		fromPool = true

		if g.info.ConnectionTTL > 0 && time.Since(createdAt) > g.info.ConnectionTTL {
			conn.Close()
			conn = nil
			fromPool = false
		}
	default:
		// Pool is empty.
	}

	if conn == nil {
		if err := ctx.Err(); err != nil {
			return userDirectory{}, err
		}
		var err error
		conn, err = currentLdapConnector(g.info)
		if err != nil {
			return userDirectory{}, fmt.Errorf("%w: %w", ErrLDAPConnection, err)
		}
		contract.Ensure(conn != nil, "LDAP connector returned neither a connection nor an error")
		createdAt = time.Now()
	}

	lookup := func(conn ldapClient) (userDirectory, error) {
		if domain != "" {
			known, err := g.knownDomains(conn)
			if err != nil {
				return userDirectory{}, err
			}
			if !known[domain] {
				return userDirectory{}, foreignDomainError(domain, username)
			}
		}
		return getUserDirectory(ctx, conn, g.info, username)
	}

	dir, err = lookup(conn)
	if err != nil && fromPool && !errors.Is(err, ErrUserNotFound) {
		// The pooled connection may be stale — close it and retry once with a
		// freshly dialed connection.
		firstErr := err
		conn.Close()

		if ctxErr := ctx.Err(); ctxErr != nil {
			return userDirectory{}, ctxErr
		}
		conn, err = currentLdapConnector(g.info)
		if err != nil {
			// Preserve both the failure that prompted the retry and the
			// dial failure that followed it.
			return userDirectory{}, fmt.Errorf("%w: %w", ErrLDAPConnection, errors.Join(firstErr, err))
		}
		contract.Ensure(conn != nil, "LDAP connector returned neither a connection nor an error")
		createdAt = time.Now()

		dir, err = lookup(conn)
	}

	switch {
	case err == nil:
		g.put(conn, createdAt)
		return dir, nil
	case errors.Is(err, ErrUserNotFound):
		// The directory answered, so the connection is still good.
		g.put(conn, createdAt)
		return userDirectory{}, err
	default:
		conn.Close()
		return userDirectory{}, fmt.Errorf("%w: %w", ErrLDAPLookup, err)
	}
}

// knownDomains returns the names of the directory's domain, discovering them
// over conn the first time. A failed discovery is not remembered, so the next
// lookup tries again.
func (g *GroupLookup) knownDomains(conn ldapClient) (map[string]bool, error) {
	g.domMu.Lock()
	defer g.domMu.Unlock()
	if g.domains != nil {
		return g.domains, nil
	}
	domains, err := discoverDomains(conn, g.info.UsersDN)
	if err != nil {
		return nil, err
	}
	g.domains = domains
	return domains, nil
}

// foreignDomainError reports a user from a domain the directory does not serve.
func foreignDomainError(domain, username string) error {
	return fmt.Errorf("%w: %q is from domain %q, which this directory does not serve", ErrUserNotFound, username, domain)
}

// Groups returns username's Active Directory group memberships as distinguished
// names, using the same pooled connections and service-account bind as
// Middleware. username is normalized the same way the authentication
// middleware normalizes it (stripping a DOMAIN\ prefix or @REALM suffix and
// lowercasing), so a token-derived username works the same here as it does
// through Middleware. A domain-qualified username is checked against the
// directory's domain the same way Middleware checks the authenticated domain:
// one from another domain is ErrUserNotFound. Errors wrap ErrLDAPConnection,
// ErrLDAPLookup, or ErrUserNotFound.
//
// ctx is honored as a deadline on the caller's wait, not as a cancellation of
// the search itself: the go-ldap client sets its timeout per connection, so an
// in-flight search cannot be interrupted. When ctx is done first, Groups returns
// ctx.Err() promptly and the search continues in the background, bounded by the
// per-operation LdapServerInfo.Timeout, after which its connection returns to
// the pool. The effective wait is therefore min(ctx deadline, Timeout). The
// background lookup does check ctx before starting any new expensive work of
// its own — dialing a replacement connection, or issuing another batch of
// group searches — so a burst of abandoned calls does not pile unbounded
// connections onto the directory.
func (g *GroupLookup) Groups(ctx context.Context, username string) ([]string, error) {
	contract.Require(ctx != nil, "Groups needs a context")
	groups, err := g.groups(ctx, username)
	contract.Ensure(err != nil || groups != nil, "Groups succeeded with a nil group set")
	contract.Ensure(err == nil || groups == nil, "Groups failed but returned groups")
	return groups, err
}

// groups is the unchecked body of Groups.
func (g *GroupLookup) groups(ctx context.Context, username string) ([]string, error) {
	domain, username := SplitPrincipal(username)
	if username == "" {
		return nil, fmt.Errorf("%w: empty username", ErrUserNotFound)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	type lookup struct {
		dir userDirectory
		err error
	}
	// Buffered so an abandoned lookup never blocks its goroutine forever.
	done := make(chan lookup, 1)
	go func() {
		var res lookup
		defer func() {
			// This goroutine belongs to no request, so nothing above it would
			// recover a contract violation: it would end the whole process.
			// Report it instead as a failed lookup - membership unknown.
			if v := contract.AsViolation(recover()); v != nil {
				res = lookup{err: fmt.Errorf("%w: %w", ErrLDAPLookup, v)}
			}
			done <- res
		}()
		res.dir, res.err = g.directory(ctx, domain, username)
	}()

	select {
	case r := <-done:
		if r.err != nil {
			return nil, r.err
		}
		return r.dir.groups, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Middleware satisfies func(http.Handler) http.Handler. It injects the
// authenticated caller's group memberships into the request context under
// ContextKeyUserGroups - and, when LdapServerInfo.UserAttributes is set, their
// requested directory attributes under ContextKeyUserAttributes. It must run
// after authentication has placed the username under ContextKeyUsername and
// the user's domain under ContextKeyUserDomain. A request without a domain is
// refused as unauthorized; a user from a domain the directory does not serve
// is handled as unknown to it.
func (g *GroupLookup) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if enriched := guardStep(w, r, g.opts, g.enrich); enriched != nil {
			next.ServeHTTP(w, enriched)
		}
	})
}

// enrich is the work of Middleware on one request: it returns the request to
// hand on, carrying the groups and any configured attributes, or nil when it
// has refused the request itself.
func (g *GroupLookup) enrich(w http.ResponseWriter, r *http.Request) (out *http.Request) {
	defer func() {
		if out == nil {
			return
		}
		// Whatever goes on carries a group set and, when attributes are
		// configured, an attribute map: "LDAP ran" must always be visible.
		_, haveGroups := out.Context().Value(ContextKeyUserGroups).([]string)
		contract.Ensure(haveGroups, "request handed on without a group set")
		if len(g.info.UserAttributes) > 0 {
			_, haveAttrs := out.Context().Value(ContextKeyUserAttributes).(map[string][]string)
			contract.Ensure(haveAttrs, "request handed on without the configured attributes")
		}
	}()

	// If the enriched values are already in the context, do nothing. When
	// attributes are configured, both must be present to skip: a resumed
	// session that restored only groups still needs the attribute lookup.
	_, haveGroups := r.Context().Value(ContextKeyUserGroups).([]string)
	_, haveAttrs := r.Context().Value(ContextKeyUserAttributes).(map[string][]string)
	if haveGroups && (haveAttrs || len(g.info.UserAttributes) == 0) {
		return r
	}

	username, ok := r.Context().Value(ContextKeyUsername).(string)
	if !ok || username == "" {
		// This should not happen if SPNEGOMiddleware is working, but we check for safety.
		g.opts.GetOnUnauthorized()(w, r, fmt.Errorf("user not found in context"))
		return nil
	}

	// The domain authentication recorded keeps a user of another domain
	// from being matched to a same-named account here. Without it that
	// check cannot be made, so the request is refused rather than looked
	// up by bare account name: fail closed. A resumed session must
	// restore the domain with the username (gwim.SetIdentity).
	domain, _ := r.Context().Value(ContextKeyUserDomain).(string)
	if domain == "" {
		g.opts.GetOnUnauthorized()(w, r, fmt.Errorf("user %q has no recorded domain; restore sessions with SetIdentity", username))
		return nil
	}
	dir, err := g.directory(r.Context(), strings.ToLower(domain), username)
	switch {
	case err == nil:
	case errors.Is(err, ErrUserNotFound):
		// A deleted or disabled account is not a server error. When asked
		// to, refuse it outright - for applications that treat every
		// authenticated user as authorized.
		if g.info.RejectUnknownUsers {
			g.opts.GetOnUserNotFound()(w, r, err)
			return nil
		}
		// Otherwise an account the directory does not know has no
		// memberships: let it through with an empty set so authorization
		// downstream denies it.
		dir = userDirectory{groups: []string{}, attributes: map[string][]string{}}
	case errors.Is(err, ErrLDAPConnection):
		g.opts.GetOnLdapConnectionError()(w, r, err)
		return nil
	default:
		g.opts.GetOnLdapLookupError()(w, r, err)
		return nil
	}
	// A looked-up group set is never nil: empty means "no memberships",
	// which downstream authorization must be able to tell from "not run".
	contract.Invariant(dir.groups != nil, "looked-up group set is nil")

	ctx := context.WithValue(r.Context(), ContextKeyUserGroups, dir.groups)
	if len(g.info.UserAttributes) > 0 {
		attrs := dir.attributes
		if attrs == nil {
			attrs = map[string][]string{}
		}
		ctx = context.WithValue(ctx, ContextKeyUserAttributes, attrs)
	}
	return r.WithContext(ctx)
}

// LdapGroupProvider returns the group-injecting middleware described on
// GroupLookup.Middleware, plus a Closer that drains its connection pool.
// NewGroupLookup offers the same middleware alongside the synchronous Groups
// lookup; this remains the convenient form when only the middleware is wanted.
func LdapGroupProvider(ldapServerInfo LdapServerInfo, opts AuthErrorHandlers) (func(http.Handler) http.Handler, io.Closer) {
	g := NewGroupLookup(ldapServerInfo, opts)
	return g.Middleware, g
}
