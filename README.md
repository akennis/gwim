# gwim

**Windows-native Kerberos/NTLM authentication and TLS for Go HTTP servers.**

Deploying a Go service inside a corporate Active Directory domain normally means standing up IIS or a reverse proxy just to get Windows integrated authentication, authorization, and TLS. `gwim` removes that requirement. It wraps any `http.Handler` with Windows-native Kerberos authentication, enriches the request context with LDAP group memberships, and pulls TLS certificates straight from the Windows certificate store — letting you ship a single self-contained web server `.exe` that runs seamlessly in a Windows domain environment. With `gwim`, you can run Go websites securely right where your users are and just how your Windows infrastructure is configured.

## Prerequisites

| Requirement | Needed for |
|---|---|
| Windows OS | All features (library uses Windows SSPI / CryptoAPI) |
| Active Directory domain membership | Kerberos authentication |
| A registered SPN for the server host (e.g. `HTTP/myserver.corp.local`) | Kerberos authentication |
| A certificate imported into the Windows certificate store | `GetWin32CertExact` / `GetCertificateFuncExact` |
| LDAP-reachable domain controller + a service account SPN | `NewLDAPProvider` |

## Installation

```bash
go get github.com/akennis/gwim
```

## Quick Start

The snippet below is the smallest possible secure server using `gwim`. It retrieves a TLS certificate from the Windows certificate store, wraps a handler with Kerberos authentication, and starts listening. Error handling is omitted for brevity.

```go
package main

import (
    "crypto/tls"
    "log"
    "net/http"
    "time"

    "github.com/akennis/gwim"
)

func main() {
    mux := http.NewServeMux()
    mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
        username, _ := gwim.User(r)
        w.Write([]byte("Hello, " + username))
    })

    // Create a Kerberos authentication provider
    sspiProvider, _ := gwim.NewSSPIProvider()
    defer sspiProvider.Close()

    // Retrieve a TLS certificate from the Windows certificate store
    certSource, _ := gwim.GetWin32CertExact("myserver.corp.local", gwim.CertStoreLocalMachine)
    defer certSource.Close()

    srv := &http.Server{
        Addr:    ":8443",
        Handler: sspiProvider.Middleware(mux),
        TLSConfig: &tls.Config{
            Certificates: []tls.Certificate{certSource.Certificate},
            MinVersion:   tls.VersionTLS13,
        },
        ReadHeaderTimeout: 10 * time.Second,
        IdleTimeout:       2 * time.Minute,
    }

    // Required: prepares the server for the middleware. Without it every
    // authenticated request is refused.
    if err := gwim.ConfigureServer(srv, sspiProvider); err != nil {
        log.Fatal(err)
    }

    // Windows authenticates the current domain user transparently —
    // no login prompt, no credentials to manage.
    log.Fatal(srv.ListenAndServeTLS("", ""))
}
```

## How It Works

Requests flow through the middleware chain in the following order:

```
Client Request
  │
  ▼
SSPI Middleware (Kerberos or NTLM negotiation)
  │  ── sets the authenticated username in the request context
  ▼
LDAP Middleware (optional)
  │  ── looks up the user's group memberships and adds them to the context
  ▼
Your Application Handler
  │  ── reads username via gwim.User(r)
  │  ── reads groups  via gwim.UserGroups(r)
```

> [!IMPORTANT]
> **Middleware Order:** `SSPIProvider` must always be applied *before* `LDAPProvider` (i.e. `SSPIProvider` should be the outermost middleware). This ensures the user's identity is established in the request context before the LDAP provider attempts to look up their group memberships.

For a step-by-step walkthrough of a Kerberos login from Chrome, with a sequence diagram covering server startup, each Windows SSPI call on both sides, multi-leg continuation and channel binding, see [How a Kerberos login works](docs/kerberos-flow.md).

## Usage Examples

See the [examples](examples) directory for complete, runnable servers:

- [**Minimal secure server**](examples/min-win-server/main.go) — TLS + Kerberos/NTLM authentication with optional LDAP group lookup, in under 200 lines.
- [**Session-enabled secure server**](examples/sec-win-server/main.go) — adds session management and caching so that authentication and LDAP lookups happen once per session rather than on every request, with graceful shutdown and zero-downtime certificate rotation.
- [**list-certs**](examples/list-certs/main.go) — CLI utility that prints, for every certificate in the Windows store, the names (Common Name and DNS names) that can be passed to `GetWin32CertExact` / `-cert-subject`, marking which certificates `gwim` can actually load and which share a name with another. Run `go run ./examples/list-certs` (add `-store both -all` to see everything).

## API

### Authentication

`gwim` uses the **Middleware Factory Pattern**: create a provider once at startup, then register its `.Middleware` method with any router's `Use()` call or use it to wrap handlers manually. The `.Middleware` method satisfies the standard `func(http.Handler) http.Handler` signature, making it compatible with any router that supports standard Go middleware.

#### `NewSSPIProvider`

```go
sspiProvider, err := gwim.NewSSPIProvider(opts ...SSPIOption) (*SSPIProvider, error)
```

Acquires Windows SSPI credentials and returns a provider. Any credential acquisition error is surfaced here at startup rather than on the first request.

```go
// Kerberos (production default)
sspiProvider, err := gwim.NewSSPIProvider()

// NTLM (local / non-domain development)
sspiProvider, err := gwim.NewSSPIProvider(gwim.WithNTLM())

// With custom error handling
sspiProvider, err := gwim.NewSSPIProvider(
    gwim.WithNTLM(),
    gwim.WithSSPIErrorHandlers(gwim.AuthErrorHandlers{
        OnGeneralError: myErrorHandler,
    }),
)
```

Use the provider:

```go
// Standard net/http
handler := sspiProvider.Middleware(mux)

// Any router with Use()
router.Use(sspiProvider.Middleware)
```

**SSPIOption functions:**

| Option | Description |
|---|---|
| `WithNTLM()` | Accept NTLM as well as Kerberos: the server offers both the `Negotiate` and `NTLM` schemes, and clients that can use Kerberos still do. Required for non-domain or localhost scenarios. Without it (the default) only Kerberos is accepted. |
| `WithSSPIErrorHandlers(h AuthErrorHandlers)` | Override default error responses. |
| `WithChannelBinding(mode ChannelBindingMode)` | Bind each authentication to the TLS connection it arrived on, so a login captured elsewhere cannot be relayed to this server. On by default (`ChannelBindingWhenSupported`); pass `ChannelBindingOff` to turn it off. See below. |
| `WithMaxPendingHandshakes(n int)` | Cap the logins kept between legs (every NTLM login, and the rare Kerberos one that needs a second leg); default `DefaultMaxPendingHandshakes`, 10000. Each holds a Windows security context that any client can open before authenticating. When the cap is full, a new login replaces the longest-waiting one if that has expired or waited over a second for its next leg; otherwise it is refused through `OnAuthFailed` with `gwim.ErrTooManyHandshakes`. Logins that finish in one leg are never refused. |
| `WithAllowedDomains(domains ...string)` | Only accept clients from the listed domains (case-insensitive); anyone else gets `403 Forbidden`. Kerberos reports the realm as a DNS name (`CORP.EXAMPLE.COM`) and NTLM reports the NetBIOS name (`CORP`), so list both forms. |

> [!WARNING]
> **`User` returns the account name without its domain.** Windows accepts a client from any domain the server trusts — another domain in the forest, an externally trusted domain, or a local account on the server itself — so `CORP\alice`, `PARTNER\alice` and `WEBSRV01\alice` all arrive as `alice`. The LDAP provider checks the domain before it looks the name up (see `WithLDAPDomains`), but your own code that trusts `User` alone does not. Unless your server can only ever see one domain, pass `WithAllowedDomains` (or check `UserDomain` yourself):
>
> ```go
> sspiProvider, err := gwim.NewSSPIProvider(
>     gwim.WithAllowedDomains("CORP", "corp.example.com"),
> )
> ```

**Lifecycle:** Call `sspiProvider.Close()` on server shutdown to release Windows credential handles.

> [!NOTE]
> **Kerberos should be used in production** as it is significantly more secure. NTLM support is included only to facilitate local development where the developer is hitting the server from a browser on the same host (a scenario where Kerberos loopback authentication does not work). Without `WithNTLM` the middleware accepts Kerberos only: it offers only the `Negotiate` scheme, refuses a raw NTLM token at once, and refuses a Negotiate handshake that settles on NTLM (or on any package but Kerberos). Leave `WithNTLM` out wherever Kerberos must be required. With it, a handshake must still end in Kerberos or NTLM; any other package Negotiate might settle on is refused. A successful Kerberos response carries the server's mutual-authentication token in `WWW-Authenticate`, so clients can verify the server.

#### `ConfigureServer` (required)

```go
gwim.ConfigureServer(server *http.Server, p *SSPIProvider) error
```

**Every `http.Server` that serves an `SSPIProvider`'s middleware must be passed to `ConfigureServer`**, after `server.TLSConfig` is set and before the server starts. It is not optional, whichever protocol you use:

- It gives every connection a unique ID. NTLM needs this on every login, to tie its two legs to the connection they began on. Kerberos needs it whenever SSPI does not finish a Negotiate exchange in one leg; most clients finish in one, so a server without it would work in testing and then fail for the occasional client.
- Unless `p` was created with `WithChannelBinding(gwim.ChannelBindingOff)`, it also records the certificate each TLS connection presented (see below). `server.TLSConfig` must then be set; passing the certificate only as files to `ListenAndServeTLS` is not enough.
- It wraps any existing `ConnContext` and `ConnState`, so callbacks you set keep working. Set them **before** calling `ConfigureServer`. The `ConnState` hook drops a login a client left half finished as soon as its connection closes. A `ConnState` callback assigned afterwards must call the one it replaces; otherwise such logins are dropped only when they expire.

**Forgetting it is caught on the first request.** The middleware checks every request, before anything else, and refuses any that did not arrive on a server prepared by `ConfigureServer`, the very first challenge included. It calls `OnServerNotConfigured` with an error wrapping `gwim.ErrServerNotConfigured`. The default handler logs the mistake once and answers `500 Internal Server Error`. Nothing is authenticated until the server is fixed.

If one server carries the middleware of several providers, pass the one with channel binding on, if any.

#### TLS is required

The middleware authenticates only over TLS. A request that arrives over plain HTTP is refused before anything else, before any challenge is sent, so a client is never asked to send its Kerberos ticket or NTLM response in the clear. The refusal goes through `OnTLSRequired` with `gwim.ErrTLSRequired` (default: `403 Forbidden`). There is no option to turn this off.

TLS must terminate in the Go process. Behind a TLS-terminating proxy or load balancer the request reaches gwim over plain HTTP and is refused.

To send visitors who type `http://` to the HTTPS address, run a separate server on port 80 that only redirects and carries no gwim middleware:

```go
go http.ListenAndServe(":80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
}))
```

**NTLM and HTTP/2:** NTLM tokens are only accepted over HTTP/1.x, because HTTP/2 multiplexes requests over one connection and a handshake cannot be tied to it. HTTP/2 can stay enabled on the server — the challenge is still sent over it, and browsers respond by repeating the request over HTTP/1.1. A client that sends an NTLM token over HTTP/2 gets an authentication failure (`OnAuthFailed`).

#### `WithChannelBinding`

```go
sspiProvider, err := gwim.NewSSPIProvider(
    gwim.WithChannelBinding(gwim.ChannelBindingRequired),
)

srv := &http.Server{Addr: addr, Handler: handler, TLSConfig: tlsConfig}
if err := gwim.ConfigureServer(srv, sspiProvider); err != nil {
    log.Fatal(err)
}
```

Without channel binding, an attacker who can get a user's machine to authenticate to something the attacker controls can forward that authentication to your server and be accepted as that user (a *relay*). Channel binding (Windows calls it Extended Protection for Authentication) closes this: the client states, inside its Kerberos or NTLM token, which server certificate it was talking to, and a token relayed from another connection states the wrong one.

| Mode | Behaviour |
|---|---|
| `ChannelBindingOff` | No binding. |
| `ChannelBindingWhenSupported` | Rejects a wrong binding, and a missing binding from a client that supports channel binding. Still accepts clients that predate channel binding altogether. This is the default. |
| `ChannelBindingRequired` | Rejects every client that does not present the correct binding. |

With channel binding on, `ConfigureServer` also records which certificate each TLS connection presented. It then:

- requires `TLSConfig.GetCertificate`, at most one entry in `TLSConfig.Certificates`, or both; `GetConfigForClient` is not supported;
- moves certificate selection into `GetCertificate` (a static certificate is served from there and `Certificates` is emptied);
- switches TLS session resumption off, since a resumed handshake presents no certificate to record — every new connection does a full handshake.

Things to know:

- **Turning it off.** Pass `WithChannelBinding(gwim.ChannelBindingOff)` when clients cannot send the binding, or when your `TLSConfig` cannot meet the requirements above (for example it needs `GetConfigForClient`).
- **It fails closed.** With a mode other than `ChannelBindingOff`, a TLS request whose connection has no recorded certificate is refused with `OnAuthFailed`, and one on a server `ConfigureServer` prepared for a provider without channel binding is refused with `OnServerNotConfigured`.
- **Clients must send the binding.** Browsers on Windows do. A program that authenticates through SSPI without supplying one is refused in *both* modes, because Windows marks its tokens as coming from a binding-capable client. This package's own `NewNegotiateTransport` sends it, as long as its base transport is an `*http.Transport` (see [channel binding on the client](#authenticated-http-client-channel-binding)).
- **Verification status.** NTLM enforcement is covered by an automated test against real SSPI over real TLS. Kerberos enforcement has been confirmed against an Active Directory domain controller in all three modes, in one- and multi-leg logins (see [`integration_tests/krb5multileg`](integration_tests/krb5multileg/README.md)): the correct binding is accepted; a missing binding is refused under `ChannelBindingRequired` and accepted under `ChannelBindingWhenSupported`; a missing binding from a client that claims binding support, and a binding for another certificate, are refused under both.

### LDAP Group Authorization

#### `NewLDAPProvider`

```go
ldapProvider, err := gwim.NewLDAPProvider(opts ...LDAPOption) (*LDAPProvider, error)
```

Returns a provider that enriches an authenticated request's context with the user's Active Directory group memberships (transitively, via the `tokenGroups` attribute). Groups are returned as LDAP Distinguished Names (DNs), e.g. `CN=AppAdmins,OU=Groups,DC=corp,DC=local`.

**Startup validation:** `NewLDAPProvider` performs a synchronous connectivity check before returning. It opens a TLS (LDAPS) connection to the configured address, authenticates via GSSAPI/Kerberos bind using the server's current-user credentials, and executes a RootDSE search. If any step fails, an error is returned here at startup rather than on the first request.

At runtime, the provider maintains an internal connection pool (capacity: 10). A pooled connection older than its TTL is discarded before use. A lookup that fails on a pooled connection is assumed to have hit a stale one, so the connection is closed and the lookup is retried exactly once on a freshly dialled connection; a second failure is reported to the caller.

```go
ldapProvider, err := gwim.NewLDAPProvider(
    gwim.WithLDAPAddress("dc01.corp.local:636"),
    gwim.WithLDAPUsersDN("OU=Users,DC=corp,DC=local"),
    gwim.WithLDAPServiceAccountSPN("LDAP/DC1.corp.local"),
)
if err != nil {
    log.Fatalf("failed to create LDAP provider: %v", err)
}

// Wrap the LDAP-wrapped handler with SSPI (SSPI runs first)
handler = sspiProvider.Middleware(ldapProvider.Middleware(mux))

// Or with a router
router.Use(sspiProvider.Middleware)
router.Use(ldapProvider.Middleware)
```

**LDAPOption functions:**

| Option | Description |
|---|---|
| `WithLDAPAddress(addr string)` | Host and port of the LDAP / domain controller (LDAPS is always used) |
| `WithLDAPUsersDN(dn string)` | Distinguished Name of the OU containing user accounts |
| `WithLDAPServiceAccountSPN(spn string)` | SPN of the LDAP service account used for GSSAPI bind |
| `WithLDAPTimeout(d time.Duration)` | Per-operation timeout; zero or negative means `DefaultLdapTimeout` (5s). It cannot be disabled: the concurrency cap relies on every lookup ending |
| `WithLDAPConnectionTTL(d time.Duration)` | Max lifetime of a pooled connection; defaults to `DefaultLdapTTL` (1h) |
| `WithLDAPUserAttributes(attrs ...string)` | Also read these AD attributes for the user (e.g. `"mail"`, `"displayName"`) on the same search as group resolution — no extra round trip. Exposed via `UserAttributes` / `UserAttribute` / `UserMail` |
| `WithLDAPMaxConcurrentLookups(n int)` | Maximum directory lookups in progress at once, across `Middleware` and `Groups` (default: `DefaultLdapMaxConcurrentLookups`, 32). Lookups over the limit wait for a free slot until their context ends. `0` removes the cap |
| `WithLDAPRejectUnknownUsers()` | Refuse (`403` by default, via `OnUserNotFound`) a user the directory does not know under the users DN, has disabled, or finds ambiguous, instead of passing the request on with no groups. Use it when every authenticated user is treated as authorized |
| `WithLDAPDomains(domains ...string)` | The domain the directory holds accounts for, by both names (`"CORP"`, `"corp.example.com"`). A user who authenticated from any other domain is treated as unknown to the directory - no groups, or refused under `WithLDAPRejectUnknownUsers` - instead of getting the groups of a same-named account of yours. When omitted, both names are discovered from the directory on first use (DNS name from the users DN, NetBIOS name from the domain's `crossRef`) |
| `WithLDAPErrorHandlers(h AuthErrorHandlers)` | Override default error responses |

**Lifecycle:** Call `ldapProvider.Close()` on server shutdown to drain the connection pool and release Windows credentials used for the LDAP bind.

#### `Groups`

```go
func (p *LDAPProvider) Groups(ctx context.Context, username string) ([]string, error)
```

The lookup `Middleware` performs, made available to callers that have no request in hand — re-checking membership on a timer for a username recovered from a token, for example. It uses the same pooled connections and service-account bind, and returns the same transitive group DNs.

```go
groups, err := ldapProvider.Groups(ctx, "ajones")
switch {
case err == nil:
    // groups holds the user's transitive memberships as DNs.
case errors.Is(err, gwim.ErrUserNotFound):
    // The directory answered: no such account, disabled, or ambiguous.
    // A definitive deny — not an outage.
case errors.Is(err, gwim.ErrLDAPConnection), errors.Is(err, gwim.ErrLDAPLookup):
    // Membership is unknown. Decide whether to fail open or closed.
default:
    // ctx.Err(): the caller's deadline elapsed or the call was cancelled.
}
```

**Errors.** Every directory failure wraps one of three sentinels, so callers can classify without parsing messages. The concrete error from the directory is wrapped alongside and stays reachable through `errors.Unwrap`.

| Sentinel | Meaning | Membership |
|---|---|---|
| `ErrLDAPConnection` | The directory could not be reached, or the GSSAPI bind failed | Unknown |
| `ErrLDAPLookup` | The directory was reachable but the search failed | Unknown |
| `ErrUserNotFound` | The directory answered; the account does not exist, is disabled, or matched more than one entry. Wraps `ErrLDAPLookup` | Definitively none |

The `ErrUserNotFound` / `ErrLDAPLookup` split is the one that matters for an authorization decision: the first is an answer, the second is an outage. Code that only needs "could not determine membership" can test `ErrLDAPLookup` alone and still catch both.

**Context.** `ctx` bounds how long `Groups` waits, not the search itself. The underlying `go-ldap` client applies its timeout per connection rather than per call, so an in-flight search cannot be interrupted. When `ctx` is done first, `Groups` returns `ctx.Err()` promptly and the search runs to completion in the background, bounded by `WithLDAPTimeout`, after which its connection returns to the pool. The effective wait is `min(ctx deadline, WithLDAPTimeout)`.

`Middleware` and `Groups` share one pool and one `Close`; using both on the same provider is expected.

**Load on the directory.** The provider does not cache results: every request that reaches the middleware without groups already in its context costs at least two directory searches. Cache groups per session and restore them with `SetUserGroups`, as [sec-win-server](examples/sec-win-server/main.go) does. As a backstop, at most 32 lookups run at once by default; further ones wait for a free slot, so a burst of requests cannot open an unbounded number of connections to the domain controller. Change the limit with `WithLDAPMaxConcurrentLookups`.

> [!IMPORTANT]
> **Changed behaviour.** Earlier versions had no limit and opened a new connection for every lookup that found the pool empty. A deployment that runs more than 32 lookups at the same moment will now see the excess wait. Raise the limit, or pass `WithLDAPMaxConcurrentLookups(0)` to restore the old behaviour.

#### `NewGSSAPIClient`

```go
func NewGSSAPIClient(state tls.ConnectionState) (*GSSAPIClient, error)
```

Returns the client side of a Kerberos (SASL GSSAPI) bind made as the account the process runs as — the bind `LDAPProvider` performs — for a connection you open yourself. Use it for directory work the provider does not cover: reading other attributes, querying one particular domain controller, or modifying entries. No service-account password is needed. gwim does not dial or own the connection, so its address, TLS settings and timeouts stay yours.

`GSSAPIClient` has the method set of the `GSSAPIClient` interface in `github.com/go-ldap/ldap/v3`, so it can be handed straight to `GSSAPIBind`:

```go
conn, err := ldap.DialURL("ldaps://dc01.corp.local:636")
if err != nil {
    return err
}
defer conn.Close()

state, _ := conn.TLSConnectionState()
client, err := gwim.NewGSSAPIClient(state)
if err != nil {
    return err
}
if err := conn.GSSAPIBind(client, "ldap/dc01.corp.local", ""); err != nil {
    return err
}
// conn.Search(...), conn.Modify(...)
```

**Channel binding:** the bind carries the server certificate from `state`, so a domain controller that enforces LDAP channel binding accepts it and the tokens are useless on any other connection. Pass the state of the very connection the bind is sent on.

**TLS is required.** The client negotiates no SASL security layer and leaves protecting the session to TLS, so `NewGSSAPIClient` refuses a state with no server certificate. Certificate verification is the dialer's job — do not disable it.

**Lifecycle:** a client serves one bind at a time and is not safe for concurrent use. `GSSAPIBind` releases its Windows handles when the bind ends, successful or not, by calling `DeleteSecContext`.

### Outbound Authentication (Client)

Authenticate requests *to* another service as the calling process's own Windows identity — for a service, the account it runs under. No keytab, no stored password, and no user impersonation.

- `NewNegotiateTransport(spn string, opts ...ClientTransportOption) (http.RoundTripper, io.Closer, error)` — Kerberos (SPNEGO) against `spn`, e.g. `HTTP/api.example.local`. Handles multi-leg negotiation. Every handshake requests Kerberos mutual authentication. If the server returns a mutual authentication token it is verified and a failure aborts the request; a response without one is accepted, so the server's identity rests on TLS certificate validation — do not disable it. Pass `WithClientRequireMutualAuth` to refuse such responses instead. Pass `WithNTLMFallback` to also attempt NTLM-within-SPNEGO when the server rejects Kerberos with a bare 401, matching browser behaviour.

Credentials are acquired up front so a misconfigured account fails at startup rather than on the first request; call `Close()` on the returned `io.Closer` on shutdown.

| Option | Description |
| --- | --- |
| `WithClientBaseTransport(rt http.RoundTripper)` | RoundTripper that sends the authenticated requests |
| `WithNTLMFallback()` | Fall back to NTLM-within-SPNEGO when the server rejects Kerberos with a bare 401; also switches the default base transport to one that pins connections and disables HTTP/2 |
| `WithClientAllowedHosts(hosts ...string)` | Hosts (without port) that may receive credentials, replacing the default of the host named in the SPN |
| `WithClientAllowInsecureHTTP()` | Also authenticate over plain `http://`. Local testing only: tokens are exposed to anyone on the network path |
| `WithClientRequireMutualAuth()` | Refuse any response from a server that did not prove its identity with Kerberos mutual authentication (no final token, or Negotiate settled on NTLM). Cannot be combined with `WithNTLMFallback` |

**Where credentials go.** The transport only authenticates requests to the host named in the SPN, and only over `https://`. Anything else — a redirect to another host, or an `http://` URL — is still sent, but with no credentials, so a redirect cannot carry the service account's identity to a host you did not name. If your URL's host differs from the SPN's (an alias, a CNAME, an IP address), list it with `WithClientAllowedHosts`. An SPN with no host part (not of the form `class/host`) is rejected unless `WithClientAllowedHosts` is given.

> [!IMPORTANT]
> **Changed behaviour.** Earlier versions sent credentials with every request regardless of host or scheme. Callers that relied on that — `http://` URLs, or a URL host that is not the SPN's host — now reach the server unauthenticated (typically a `401`) until they add `WithClientAllowInsecureHTTP` or `WithClientAllowedHosts`.

```go
rt, closer, err := gwim.NewNegotiateTransport("HTTP/api.example.local")
if err != nil {
    log.Fatalf("failed to prepare Negotiate transport: %v", err)
}
defer closer.Close()

client := &http.Client{Transport: rt, Timeout: 15 * time.Second}
resp, err := client.Get("https://api.example.local/auth/token")
```

Build requests that carry a body with `http.NewRequest` and a `*bytes.Reader`, `*bytes.Buffer` or `*strings.Reader` so the body can be replayed if the server needs more than one leg. A `401` the server does not accompany with a continuation token is returned to the caller unchanged.

<a id="authenticated-http-client-channel-binding"></a>
**Channel binding:** over `https://` each authentication is bound to the server certificate of the TLS connection it is sent on, so a server that enforces Extended Protection for Authentication (IIS, or `WithChannelBinding` here) accepts it and the token is useless on any other connection. Nothing needs to be switched on. The Kerberos token is bound only when the base transport is an `*http.Transport` — the default, or one passed to `WithClientBaseTransport`. If you wrap the transport in another `http.RoundTripper` (tracing, logging), the Kerberos token is sent unbound and such a server refuses it; put the wrapper around the transport `NewNegotiateTransport` returns instead. The NTLM fallback binds to the certificate seen on the Kerberos attempt's response. The binding is covered by an automated test against real SSPI over real TLS on a loopback, where Negotiate settles on NTLM; it has not been exercised with a Kerberos ticket from a domain controller, so test it in your environment before relying on it.

**NTLM and connections:** NTLM is connection-oriented — the server binds a half-finished handshake to the connection its challenge arrived on. When `WithNTLMFallback` is set, the default base transport is replaced with one that allows a single connection per host with HTTP/2 disabled, and requests are serialised so two handshakes cannot interleave on that connection. Expect one request at a time to the target. If you supply your own base transport with `WithClientBaseTransport`, it must preserve those properties.

### Request Context Helpers

- `User(r *http.Request) (string, bool)` — Returns the authenticated username from the request context.
- `SetUser(r *http.Request, username string) *http.Request` — Injects a username into the request context. A username alone is not a whole identity: the SSPI middleware skips authentication only for a request that carries both a username and a domain, and the LDAP middleware refuses a request without a domain. Use `SetIdentity` to resume a session.
- `UserDomain(r *http.Request) (string, bool)` — Returns the domain the user authenticated from, lower-cased: the Kerberos realm (`corp.example.com`) or the NTLM NetBIOS domain (`corp`). `ok` is `false` when none was recorded, e.g. on a session resumed with `SetUser` alone.
- `SetUserDomain(r *http.Request, domain string) *http.Request` — Injects the user's domain into the request context. Store it in your session next to the username and restore it along with `SetUser` (or use `SetIdentity`) so `UserDomain` keeps working on resumed requests.
- `SetIdentity(r *http.Request, username, domain string) *http.Request` — `SetUser` and `SetUserDomain` in one call; the way to resume a session. Both are required: without the domain a same-named account from a foreign domain (`PARTNER\alice`) looks like yours (`CORP\alice`), so the request fails closed — the SSPI middleware authenticates it again and the LDAP middleware refuses it.
- `UserGroups(r *http.Request) ([]string, bool)` — Returns the user's group memberships from the request context as LDAP Distinguished Names (DNs), e.g. `CN=AppAdmins,OU=Groups,DC=corp,DC=local`.
- `SetUserGroups(r *http.Request, groups []string) *http.Request` — Injects group memberships into the request context. If groups are already present when the LDAP middleware runs, the LDAP lookup is skipped — use this to restore cached groups from a session.
- `UserAttributes(r *http.Request) (map[string][]string, bool)` — Returns the AD attributes requested with `WithLDAPUserAttributes`, keyed by a lower-cased name. `ok` is `true` once the LDAP middleware or `SetUserAttributes` has run, even if the map is empty.
- `UserAttribute(r *http.Request, name string) (string, bool)` — First value of one requested attribute; `name` is matched case-insensitively. `ok` is `false` when the attribute was not requested, has no value, or the middleware has not run.
- `UserMail(r *http.Request) (string, bool)` — Shorthand for `UserAttribute(r, "mail")` — the user's real AD email address. Requires `WithLDAPUserAttributes("mail", …)`.
- `SetUserAttributes(r *http.Request, attrs map[string][]string) *http.Request` — Injects AD attributes into the request context. Like `SetUserGroups`, present values let the LDAP middleware skip its lookup — cache and restore them **together with** the groups so a resumed request never has one without the other.

Use `SetIdentity` (or `SetUser` plus `SetUserDomain`), `SetUserGroups` and (if used) `SetUserAttributes` together to restore a previously authenticated identity from a session store, avoiding re-authentication and LDAP lookups on every request:

```go
// In your session middleware, before the SSPI middleware runs:
if sessionUser, ok := getSession(r); ok {
    r = gwim.SetIdentity(r, sessionUser.Username, sessionUser.Domain)
    r = gwim.SetUserGroups(r, sessionUser.Groups)
    r = gwim.SetUserAttributes(r, sessionUser.Attributes) // if WithLDAPUserAttributes is set
}
```

See [sec-win-server/main.go](examples/sec-win-server/main.go) for a full working example of this pattern.

### TLS Certificate

- `GetWin32Cert(certSubject string, store CertStore) (*CertificateSource, error)` — Retrieves a TLS certificate from the Windows certificate store by Common Name. Use `CertStoreLocalMachine` or `CertStoreCurrentUser` for `store`. The certificate is validated before being returned: it must not be expired, must carry `ExtKeyUsageServerAuth`, and its full issuer chain must pass verification via the Windows CryptoAPI. The returned `CertificateSource.Certificate` is a `tls.Certificate` ready for use in `tls.Config.Certificates`. Call `Close()` on the source when it is no longer needed (e.g. on server shutdown) to release Windows store handles.

- `GetCertificateFunc(certSubject string, store CertStore, refreshThreshold, retryInterval time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), io.Closer, error)` — Like `GetWin32Cert` but returns a `tls.Config.GetCertificate` callback that transparently refreshes the certificate in the background when it is within `refreshThreshold` of expiry, enabling zero-downtime rotation. Pass `DefaultRefreshThreshold` and `DefaultRetryInterval` for standard values; a negative threshold or a retry interval that is not positive is rejected. A refresh only replaces the certificate being served with one that expires later — finding the same certificate again, before the renewal is deployed, changes nothing and holds no extra store handles. Call `Close()` on the returned `io.Closer` after `http.Server.Shutdown` returns; calling it again does nothing, and no refresh starts after it.

- `GetWin32CertExact(certSubject string, store CertStore) (*CertificateSource, error)` and `GetCertificateFuncExact(certSubject string, store CertStore, refreshThreshold, retryInterval time.Duration) (...)` — The same as the two functions above, but `certSubject` must be the certificate's common name or one of its DNS names, in full (case-insensitive). The whole store is examined, so a certificate with no subject that carries its names only as subject alternative names is found, and a certificate whose subject merely contains the name is ignored. When several certificates carry the name — a renewed one beside the one it replaces — the one expiring last that validates is used. **Prefer these.**

> [!WARNING]
> **`GetWin32Cert` and `GetCertificateFunc` match loosely.** The Windows store is searched with a case-insensitive *substring* match on the whole subject, and the first certificate found is used. `localhost` also matches a certificate issued to `notlocalhost.example`, and when a renewed certificate sits beside the one it replaces, either may be picked — in which case rotation never takes effect. The certificate still has to pass validation, so the risk is serving the wrong certificate, not an untrusted one. Use the `Exact` variants, which examine every certificate in the store and are not affected by either problem.

### Error Handling (`AuthErrorHandlers`)

Both `WithSSPIErrorHandlers` and `WithLDAPErrorHandlers` accept an `AuthErrorHandlers` struct to customize error responses. Each field is an `AuthErrorHandler func(w http.ResponseWriter, r *http.Request, err error)`:

| Field | Triggered when… |
|---|---|
| `OnUnauthorized` | The `Authorization` header is missing or invalid |
| `OnInvalidToken` | The base64 token from the client is malformed |
| `OnAuthFailed` | An error occurs during the SSPI/GSSAPI token exchange, or a login that needs another leg cannot be kept because `WithMaxPendingHandshakes` is reached (`err` wraps `gwim.ErrTooManyHandshakes`; answer `503 Service Unavailable` by checking `errors.Is` if you prefer it to the default `401`) |
| `OnIdentityError` | The username cannot be retrieved after successful auth |
| `OnDomainNotAllowed` | The client authenticated, but its domain is not in the `WithAllowedDomains` list (default: `403 Forbidden`) |
| `OnUserNotFound` | `WithLDAPRejectUnknownUsers` is set and the directory does not know the user, or the account is disabled (default: `403 Forbidden`) |
| `OnLdapConnectionError` | A connection to the LDAP server cannot be established |
| `OnLdapLookupError` | An error occurs during an LDAP search or lookup |
| `OnInternalError` | The middleware caught itself breaking one of its own internal invariants — a bug in `gwim`, not in the request. `err` is a `*gwim.ContractViolation` naming the check (default: `500 Internal Server Error`) |
| `OnServerNotConfigured` | The request arrived on an `http.Server` that `ConfigureServer` was not applied to — a mistake in the program, not the request. `err` wraps `gwim.ErrServerNotConfigured` (default: logs once, `500 Internal Server Error`) |
| `OnTLSRequired` | The request arrived over plain HTTP rather than TLS. It is refused before any challenge is sent; `err` wraps `gwim.ErrTLSRequired` (default: `403 Forbidden`) |
| `OnGeneralError` | Catch-all: fills in for any of the above handlers that is not explicitly set, except `OnInternalError` and `OnServerNotConfigured`, whose errors carry internal diagnostics and keep their generic 500 defaults unless set explicitly |

If no options are provided, sensible defaults are used (plain-text HTTP error responses).

Requests do not progress to the next request hander in the chain once an error has occurred.  The error handler is executed and control is sent back up the request hander chain (i.e. the earlier handlers).

## Security Considerations

Windows integrated authentication behaves differently from a login form in ways that are easy to miss. Read these before putting a `gwim` application in front of users.

### Cross-site requests (CSRF)

A browser attaches Windows credentials **automatically** to sites in its intranet zone — including on requests that a different site causes it to send. A hostile page can therefore submit a form to your application and the request arrives authenticated as whoever is looking at that page.

`SameSite` cookies do not protect you here. If the cross-site request arrives without your session cookie, the browser simply answers the `401` with a `Negotiate` header and the SSPI middleware accepts it. `gwim` does not block these requests itself; put a cross-origin check in front of the whole chain:

```go
handler = sspiProvider.Middleware(mux)
// Outermost: runs before authentication.
handler = http.NewCrossOriginProtection().Handler(handler) // Go 1.25+
```

`http.CrossOriginProtection` rejects cross-origin requests that use a state-changing method (`POST`, `PUT`, `PATCH`, `DELETE`). It lets `GET`, `HEAD` and `OPTIONS` through, so **handlers for those methods must never change state**. Requests from non-browser clients, which send neither `Origin` nor `Sec-Fetch-Site`, are also let through. On older Go versions, check `Origin` / `Sec-Fetch-Site` yourself or use per-request tokens.

### Whose account is it?

`User` returns the account name without its domain, and Windows will authenticate anyone from a domain the server trusts, as well as local accounts on the server. The LDAP provider refuses to match such a user to a same-named account in your directory, but anything that keys on `User` alone cannot tell them apart. Use `WithAllowedDomains` unless only one domain can ever reach you, and restore the domain with the username (`SetIdentity`) when resuming sessions. See the warning under [Authentication](#authentication).

### Plain HTTP

The SSPI middleware refuses every request that did not arrive over TLS, with no opt-out: over plain HTTP anyone on the network path could read the client's Kerberos ticket or NTLM response, and anyone in the middle could rewrite the authenticated request. See [TLS is required](#tls-is-required).

### Relayed logins

An attacker who can make a user's machine authenticate to something the attacker controls can forward that authentication to your server. Channel binding stops this by tying each login to your TLS certificate; it is on by default (`ChannelBindingWhenSupported`), and `WithChannelBinding` changes the mode. NTLM is the more exposed of the two protocols and is intended here for local development only. [How a Kerberos login works](docs/kerberos-flow.md) shows where the binding is computed on each side and where it is checked.

### Outbound credentials

`NewNegotiateTransport` sends the service account's credentials only to the host named in the SPN, and only over `https://`. Do not disable TLS certificate verification on its base transport: when the server returns no mutual-authentication token, the certificate is the only thing identifying the server. `WithNTLMFallback` lets the server choose NTLM by answering with a bare `401`; enable it only for targets that need it.

### Disabled and deleted accounts

Authentication proves who the caller is, not that the account is still in good standing. A Kerberos ticket issued before an account was disabled keeps working until it expires (typically up to ten hours), and so does any session your application issued. By default the LDAP middleware does not block such a user: it passes the request on with an empty group list, leaving the decision to your group checks. If your application treats every authenticated user as authorized, pass `WithLDAPRejectUnknownUsers` so the middleware refuses them. That check runs only when the middleware actually queries the directory — a request whose groups you restored from a session with `SetUserGroups` skips it — so keep the group cache and session lifetimes short.

### The request context is the source of truth

`SetIdentity` marks a request as authenticated: the SSPI middleware skips any request that already carries a username and a domain. Call it only from session code you trust, with a username that came from an earlier successful authentication, and never from a value the client supplied.

### Error handlers

The `err` passed to an `AuthErrorHandler` can contain directory details such as user distinguished names and server addresses. Log it; do not send it to the client.

## Runtime Contracts

`gwim` states its correctness conditions in code, in the design-by-contract style: the preconditions each function demands, the postconditions it promises, and the invariants its state keeps. They live in `internal/contract`.

- **Misuse of the public API is an ordinary error** wherever the function can return one — a nil option, an unknown `ChannelBindingMode` or `CertStore`, a negative LDAP connection TTL, a bad certificate refresh interval. Where it cannot, such as a context helper given a nil `*http.Request`, it panics with a `gwim:` message at the call, the way `net/http` treats a nil handler.
- **Input from outside** — client tokens, what SSPI and the directory report — is validated with ordinary errors, never with contracts.
- **Internal contracts are always on.** They are nil, length and flag checks, far cheaper than the SSPI and LDAP calls around them. A failed one is a bug in `gwim`, and it **fails closed**: the middleware answers with `OnInternalError` and the request never reaches your handler; a background certificate refresh is abandoned and the cached certificate stays in service; `LDAPProvider.Groups` returns an error wrapping `ErrLDAPLookup`; an outbound `RoundTrip` returns an error. A contract violation never crashes your process, and a panic in your own handler is never caught by `gwim`.
- **Every authenticated request is checked on the way out** of the SSPI middleware: it must carry a non-empty, normalised username and a lower-cased domain that the allow-list admits. Each of these is checked on the way in as well; the postcondition is the backstop.

Checks that cost real work — re-deriving a result to compare it with the one computed — are compiled in only with the `gwim_contracts` build tag. Run the test suite with it, and with the race detector:

```powershell
go test -tags gwim_contracts ./...
go test -race -tags gwim_contracts ./...   # needs cgo and gcc
```

The parsers that read untrusted input have fuzz targets: `FuzzSplitPrincipal`, `FuzzClientAuthChallenge`, `FuzzDomainRootDN`, and `FuzzKerberosAuthnIdentity`, which drives the authentication middleware with arbitrary headers and principals and checks that only a whole, allowed identity is ever handed on.

```powershell
go test -tags gwim_contracts -run '^$' -fuzz '^FuzzKerberosAuthnIdentity$' -fuzztime 1m ./internal/auth
```

## Integration Testing

The `integration_tests` package contains client/server tests for both NTLM and Kerberos authentication.

The quickest way to run all of them, in a real Active Directory domain, is the Azure lab: one command builds a domain, runs every suite and deletes it. See [Testing gwim in Azure](docs/azure-testing.md). The sections below run the suites on machines you already have.

### Running NTLM Tests

NTLM tests can be run locally by spawning the test server and the test runner on the same machine.

1.  Build the test server:
    ```powershell
    go build -o testserver.exe ./integration_tests/cmd/testserver/main.go
    ```
2.  Run the test server:
    ```powershell
    .\testserver.exe --addr 127.0.0.1:8080 --use-ntlm=true
    ```
3.  Run the tests:
    ```powershell
    go test -tags=integration -v ./integration_tests -server-url https://127.0.0.1:8080 -auth-mode ntlm
    ```

### Running Kerberos Tests

Kerberos tests require the test server and the test runner to be on **separate machines** within the same Active Directory domain. This is because Windows handles local Kerberos authentication (loopback) differently than remote authentication.

1.  Deploy and run `testserver.exe` on Machine A (the "server").
2.  Run the tests from Machine B (the "client") pointing to Machine A:
    ```powershell
    go test -tags=integration -v ./integration_tests -server-url https://<machine-a-hostname>:8080 -auth-mode kerberos
    ```

### Multi-leg Kerberos from Linux

`integration_tests/krb5multileg` drives a gwim server through a Kerberos login that takes two or three HTTP round trips, from a Linux client. It is a separate Go module, so its Kerberos library (`gokrb5`) is a development-only dependency that `gwim` itself never requires. See [its README](integration_tests/krb5multileg/README.md). The Azure lab runs it against all three channel binding modes.

## Code Coverage

`gwim` supports code coverage collection for out-of-process integration tests using Go 1.22's `-cover` instrumentation.

1.  Build an instrumented test server:
    ```powershell
    go build -cover -o testserver.exe ./integration_tests/cmd/testserver/main.go
    ```
2.  Run the server with `GOCOVERDIR` set to an output directory:
    ```powershell
    mkdir coverage_data
    $env:GOCOVERDIR="coverage_data"
    .\testserver.exe --addr 127.0.0.1:8080 --use-ntlm=true
    ```
3.  Run your integration tests as usual.
4.  Stop the server (Ctrl+C). The server will gracefully shut down and flush coverage data to the `coverage_data` directory.
5.  View the coverage percentage:
    ```powershell
    go tool covdata percent -i=coverage_data
    ```
6.  Generate an HTML report:
    ```powershell
    go tool covdata textfmt -i=coverage_data -o coverage.out
    go tool cover '-html=coverage.out'
    ```

## License

This project is licensed under the BSD 3-Clause License — see the [LICENSE](LICENSE) file for details.
