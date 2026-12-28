# Integration test backlog

Integration tests that gwim does not have yet. The goal is for the
[Azure lab](docs/azure-testing.md) to exercise as much of the library as
possible against real Windows, Kerberos, LDAP and TLS, not only against mocks.

Each entry gives what to test, which gwim code it reaches that no lab test does
today, and what the lab needs for it. **Lab change** says what has to be added
to the lab, if anything:

- **none**: a new test, or a new suite run, in the current lab.
- **small**: a server flag, a `$servers` line, an account in
  `directory.json` or a script step.
- **large**: a new VM, domain or forest.

Status values: `todo`, `doing`, `done`, `blocked`.

### What the lab covers today

| Area | Covered by |
|---|---|
| SSPI server, NTLM and Kerberos, channel binding off | `ntlm`, `kerberos` (`testserver`, with a raw SSPI client) |
| SSPI server, Kerberos, channel binding in all three modes | `multileg-*` (gokrb5 client from Linux) |
| SSPI server, Kerberos, `required`, Windows client | `directory-*` `TestLogin` (8443 only) |
| LDAP provider: lookup, nesting, batching, escaping, disabled and out-of-OU accounts, `mail` and `displayName` | `directory-*` `TestGroups`, `TestUserAttributes` |
| `WithLDAPRejectUnknownUsers`, refusing | `directory-erin` (403) |
| Client: `NewNegotiateTransport` with mutual authentication and channel binding | `directory-*` `TestLogin` |
| Certificate from the LocalMachine store, exact match | `min-win-server` start-up on `web01` |
| `GetCertificateFuncExact` renewal in a running server, with `required` binding before, during and after; a locked renewal key and a decoy skipped | `certrotation` (8447) |

---

## 1. Measuring coverage

### IT-1.1 Collect code coverage from a lab run
- **Status:** todo · **Lab change:** small
- **What:** build the servers with `go build -cover` and the test binaries with
  `go test -c -cover -coverpkg=github.com/akennis/gwim/...`, run them with
  `GOCOVERDIR` set, upload the data with the logs, and merge it with
  `go tool covdata` into one report per run.
- **Why first:** it shows which code paths the lab reaches and ranks the rest
  of this list. The [main README](README.md#code-coverage) already describes
  coverage for out-of-process servers.
- **Note:** a covered program writes its data only when it exits normally.
  `configure-web.ps1` stops the servers with `Stop-Process -Force`, which writes
  nothing. The servers need a graceful stop, for example a shutdown URL that
  only answers on loopback, or a stop file they watch for.

## 2. SSPI server

### IT-2.1 Windows Kerberos client against `when-supported` and `off`
- **Status:** todo · **Lab change:** none
- **What:** run `TestLogin` against 8444 and 8445 as well as 8443. Add a case
  that uses a raw SSPI client sending no bindings: it must be refused on 8443
  and 8444 (Windows marks the token as binding-capable) and accepted on 8445.
- **Reaches:** the server's channel binding checks for tokens made by the
  Windows Kerberos client. Today only gokrb5 tokens reach them in all three
  modes.

### IT-2.2 NTLM with channel binding
- **Status:** todo · **Lab change:** small
- **What:** run `min-win-server -use-ntlm` in all three binding modes, and log in
  with `NewNegotiateTransport` plus `WithNTLMFallback`, and with a raw SSPI
  client that sends no bindings. Check acceptance and refusal per
  mode, as `TestChannelBinding_Enforcement` does for Kerberos.
- **Reaches:** NTLM with Extended Protection. `testserver` forces binding off,
  so the lab never checks NTLM bindings. The README cites only a local test.

### IT-2.3 `WithAllowedDomains` refusing a login
- **Status:** todo · **Lab change:** small
- **What:** create a local account on `web01`, run a client on `web01` as that
  account with NTLM against `min-win-server -use-ntlm -allowed-domains CORP,...`,
  and expect a refusal: the identity's domain is `WEB01`. Loopback NTLM is fine
  here, because the test is about the domain check, not the protocol.
- **Reaches:** the refusing branch of the domain check. Every lab user is in
  `CORP`, so only the accepting branch runs today.

### IT-2.4 Pending handshake limit and release
- **Status:** todo · **Lab change:** small (`-max-pending` flag, or a test
  server that sets `WithMaxPendingHandshakes`)
- **What:** open N connections that each stop after the first leg (NTLM Type 1,
  or a SPNEGO `NegTokenInit` with no token), check that connection N+1 is
  refused, close one, and check that a new login is admitted again. Then
  repeat a few hundred times and check that the server's handle count on
  `web01` does not grow.
- **Reaches:** `WithMaxPendingHandshakes` and the `ConnState` hook that
  `ConfigureServer` installs, with real SSPI context handles, where a leak would
  show.

### IT-2.5 Requests after login on the same connection
- **Status:** todo · **Lab change:** none
- **What:** after a successful login, send further requests on the same
  connection with and without an `Authorization` header, interleave a failed
  login, and check each status against the documented behaviour.
- **Reaches:** the per-connection state that `ConfigureServer` keeps, with real
  contexts.

### IT-2.6 HTTP/2 and TLS session resumption
- **Status:** todo · **Lab change:** none
- **What:**
  - Offer `h2` from a client, and check that the login works and on which
    protocol it ran.
  - Reconnect with a TLS session cache, and check that the server forces a
    full handshake (`ConfigureServer` turns resumption off) and that binding
    still succeeds under `required`.
- **Reaches:** the HTTP/2 handling in the client (`isHTTP2Conn`), and the
  certificate recording in `ConfigureServer` that binding depends on.
  `TestLogin` forces HTTP/1.1 today.

### IT-2.7 Error handlers on real failures
- **Status:** todo · **Lab change:** none
- **What:** cause each failure that `WithSSPIErrorHandlers` and
  `WithLDAPErrorHandlers` can report against `min-win-server`, which sets custom
  handlers: a bad token, a refused binding, a domain that is not allowed, LDAP
  unreachable. Check that the custom handler answered, with the status and body
  it sets.
- **Reaches:** the error handlers with real SSPI and LDAP errors. The `ntlm` and
  `kerberos` suites check failures only against `testserver`'s defaults.

### IT-2.8 Other service identities
- **Status:** todo · **Lab change:** small
- **What:** run a server as `LocalSystem`, with `HTTP/web01...` registered on the
  computer account, and as a group managed service account (gMSA). Log in to
  each.
- **Reaches:** the deployments most services use. The lab runs servers only as
  a user account.

### IT-2.9 Server names that do not match the SPN
- **Status:** todo · **Lab change:** small (a DNS CNAME)
- **What:** reach `web01` by its IP address and through a CNAME. Check what the
  Windows client and `NewNegotiateTransport` do in each case (Kerberos, a fall
  back to NTLM, or a clear error) and that the server answers each correctly.
- **Reaches:** the client's SPN handling and the server's NTLM path for
  Negotiate tokens.

### IT-2.10 Kerberos failures from the KDC side
- **Status:** todo · **Lab change:** small
- **What:** clock skew beyond 5 minutes (a `-clock-offset` flag in
  `krb5multileg`, which makes its own authenticators), an expired service
  ticket, and a ticket issued before the service account's password changed.
  Each must be refused, and the server must stay healthy for the next login.
- **Reaches:** the server's handling of `SEC_E_*` Kerberos errors from real
  SSPI.

## 3. LDAP provider

### IT-3.1 Hardened domain controller: LDAP signing and channel binding
- **Status:** todo · **Lab change:** small (registry settings on `dc01`)
- **What:** set `LDAPServerIntegrity = 2` and `LdapEnforceChannelBinding = 2` on
  `dc01` and run the directory suites. These are the hardened settings Microsoft
  recommends.
- **Reaches:** `NewGSSAPIClient` and the channel bindings it builds for the LDAP
  bind. Today a DC that ignores bindings would accept a wrong one.

### IT-3.2 Accounts that exist but cannot log in
- **Status:** todo · **Lab change:** small (accounts in `directory.json`)
- **What:** a locked-out account, an expired account, an account whose password
  must change, and an account outside its logon hours. Record what `Groups` and
  the middleware report for each. The user filter excludes only disabled
  accounts, so the expected answers need deciding, then documenting.
- **Reaches:** the user filter and `WithLDAPRejectUnknownUsers`, for the account
  states it does not exclude.

### IT-3.3 Account disabled after login
- **Status:** todo · **Lab change:** small (a step that disables the account
  as an administrator)
- **What:** log in, disable the account, and send another request on a new
  connection with the still-valid ticket. With `WithLDAPRejectUnknownUsers` it
  must be refused; without it, it gets an empty group list.
- **Reaches:** the behaviour the README describes under "Disabled and deleted
  accounts", end to end.

### IT-3.4 `WithLDAPRejectUnknownUsers` off
- **Status:** todo · **Lab change:** small (a server without the option)
- **What:** as `erin`, log in to a server without the option and expect a 200
  with no groups.
- **Reaches:** the accepting branch of unknown-user handling. `min-win-server`
  always sets the option, so only the refusing branch runs today.

### IT-3.5 Connection pool lifetime, timeouts and recovery
- **Status:** todo · **Lab change:** none for TTL and load; small for outages
- **What:**
  - A short `WithLDAPConnectionTTL`, with lookups across it: a new connection
    and a new GSSAPI bind are made, and lookups keep working.
  - `WithLDAPTimeout` against an address that drops packets: the lookup ends
    within the timeout.
  - Restart the LDAP service on `dc01` with connections pooled: the next lookup
    recovers, or fails once and then recovers.
  - Many concurrent lookups with `WithLDAPMaxConcurrentLookups`: no errors, and
    no more connections than the limit.
- **Reaches:** the pool, its expiry and its error paths against a real server.
  Unit tests cover these with mocks only.

### IT-3.6 More attribute types and names
- **Status:** todo · **Lab change:** small (accounts and attributes in
  `directory.json`)
- **What:** a multi-valued attribute, a binary attribute such as `objectGUID`,
  an attribute the account does not have, and a requested attribute that does
  not exist in the schema. Also non-ASCII names: a `sAMAccountName`, a CN and a
  group name with accented letters, checked through SSPI (UTF-16) and LDAP.
- **Reaches:** attribute decoding, and name handling for non-ASCII names, end to
  end.

### IT-3.7 Several domains: `WithLDAPDomains`
- **Status:** todo · **Lab change:** large (a child domain in the forest, with
  its own DC; or a second forest with a trust)
- **What:** users from each domain log in. Their groups come from the right DC,
  `WithAllowedDomains` accepts or refuses each, and a name that exists in both
  domains resolves to the right account. Add universal groups and group
  membership across domains.
- **Reaches:** `WithLDAPDomains` and the domain discovery the unit tests mock
  (`authz_ldap_domain_test.go`). The lab has one domain today.

## 4. Client (`NewNegotiateTransport`)

### IT-4.1 Client options against real servers
- **Status:** todo · **Lab change:** small (a plain-HTTP server, and a server
  that redirects)
- **What:**
  - `WithNTLMFallback` against an NTLM-only server.
  - `WithClientRequireMutualAuth` against NTLM, which has no mutual
    authentication: it must fail.
  - `WithClientAllowedHosts`: a redirect to a host not on the list must not get
    credentials.
  - `WithClientAllowInsecureHTTP`: a plain-HTTP server is refused without it and
    used with it.
- **Reaches:** the client's option checks with real SSPI tokens. Today only the
  default path with mutual authentication runs.

### IT-4.2 Run `examples/auth-get` in the lab
- **Status:** todo · **Lab change:** none
- **What:** run the example against each server, so the documented client
  example is known to work.

## 5. Certificates

### IT-5.1 Certificate renewal while the server runs
- **Status:** done: the `certrotation` suite, with `rotate-certs.ps1` on
  `web01` (see `docs/azure-testing.md`). · **Lab change:** small (a step that adds a renewed
  certificate to `web01`'s store)
- **What:** add a renewed certificate for `web01` with a later expiry. Check that
  the server starts serving it (`GetCertificateFunc` refresh) and that logins
  under `required` still bind, now to the new certificate.
- **Reaches:** the certificate refresh loop, and the link between the served
  certificate and the one binding is checked against.

### IT-5.2 Other key and signature types
- **Status:** todo · **Lab change:** small (more certificates from the lab root)
- **What:** an ECDSA P-256 certificate, and RSA certificates signed with SHA-384
  and SHA-512, each on its own port under `required`, with the Windows and the
  Linux clients.
- **Reaches:** the `tls-server-end-point` hash for each signature algorithm, which
  must match what the client computes. The lab only uses RSA with SHA-256.

### IT-5.3 Store and matching options
- **Status:** todo · **Lab change:** small
- **What:** the server reading its certificate from the service account's
  CurrentUser store (`-cert-from-current-user`); matching by a DNS name that is
  not the CN, with and without the exact functions; and a key in a legacy
  CryptoAPI provider, which must fail with a clear error.
- **Reaches:** `GetWin32Cert`, `GetWin32CertExact` and the CurrentUser store with
  real certificates. The `internal/cert` integration tests use only a subject
  that does not exist.

## 6. Examples and environments

### IT-6.1 `sec-win-server` and session resumption
- **Status:** todo · **Lab change:** small (another `$servers` line)
- **What:** run `examples/sec-win-server`. Log in, then resume the session, and
  check that `SetIdentity` and `SetUserGroups` skip a second login and lookup.
  Check that a forged or expired session falls back to a full login.
- **Reaches:** the session helpers (`SetIdentity`, `SetUserDomain`,
  `SetUserGroups`, `SetUserAttributes`) in a real server. No lab test uses them.

### IT-6.2 Windows versions
- **Status:** todo · **Lab change:** small (image parameters in `lab.bicep`)
- **What:** run the suites with Windows Server 2025 and 2019 as well as 2022, for
  the DC and the member servers. Newer versions tighten some Kerberos and LDAP
  defaults, so a version change can break a login that works today.
- **Reaches:** the same code, against the SSPI and directory behaviour of each
  supported version.

## 7. The lab itself

### IT-7.1 Prove that interrupted runs leave nothing behind
- **Status:** todo · **Lab change:** none (the GitHub environment must allow
  the branch while this is tried, or it is run from `main`)
- **What:** each of these must end with no `gwim-it-*` group left, checked with
  `az group list --tag purpose=gwim-it` and again 20 minutes later:
  - Cancel the GitHub job about 15 seconds into "Stand up, test, tear down",
    while the deployment may not have created the group yet.
  - Cancel it during "Creating the forest", when the VMs exist.
  - Make the step time out: temporarily set its `timeout-minutes` to 10.
  - Locally, press Ctrl+C during `up`, then run `down`.
  - Stand up a lab, set its `expires` tag in the past
    (`az group update -n gwim-it-dev --set tags.expires=2000-01-01T00:00:00Z`),
    and run `reap`.
- **Why:** [Interrupted runs](docs/azure-testing.md#interrupted-runs) describes
  how cleanup survives these cases, but only ordinary failures have been
  tried. The second Azure login before teardown can only be shown to matter
  by a step that outlasts the first login, about an hour. Nor is there an
  easy way to make a cancel fail or hang, so the path where `down` deletes the
  group, checks the deployment again and fails is reasoned through, not run.
