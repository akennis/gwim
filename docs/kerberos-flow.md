# How a Kerberos login works

This page follows one Kerberos login from Chrome on Windows to a `gwim` server: how the server
prepares itself at startup, each Windows SSPI call on both sides, the extra round trips a
login sometimes needs, and where channel binding is checked.

**In short:** Chrome sends the request without credentials and gets back
`WWW-Authenticate: Negotiate`. It then asks Windows SSPI for a Kerberos ticket bound to the TLS
connection and sends the request again. `gwim` passes the token to SSPI on the server, which
usually finishes in one call. `gwim` keeps a half-finished server context between requests only
when SSPI asks for another leg, and only on the same HTTP/1.1 connection.

> **What this page is based on.** The `gwim` behaviour described here comes from the source
> code. The Chrome behaviour (which hosts it logs in to, how it builds the SPN, its HTTP/1.1
> retry, the headers it reads) comes from Chromium's documented policies and network stack, not
> from tests in this repository. Check it against your Chrome version with `chrome://net-export`
> if it matters to you.

## Sequence

```mermaid
sequenceDiagram
    autonumber
    participant C as Chrome
    participant CS as Windows SSPI (client LSASS)
    participant K as KDC (domain controller)
    participant G as gwim middleware
    participant SS as Windows SSPI (server LSASS)

    rect rgba(0, 168, 107, 0.12)
    Note over G,SS: Server startup
    G->>SS: AcquireCredentialsHandle("Negotiate", INBOUND)
    SS-->>G: credential handle
    Note over G: ConfigureServer: connection IDs, certificate capture
    end

    C->>G: GET / (no Authorization header)
    G-->>C: 401 WWW-Authenticate: Negotiate
    Note over C: Intranet zone or AuthServerAllowlist? SPN = HTTP/host
    C->>CS: InitializeSecurityContext(SPN, channel bindings)
    CS->>K: TGS-REQ for HTTP/host (skipped if a ticket is cached)
    K-->>CS: TGS-REP: service ticket
    CS-->>C: SEC_I_CONTINUE_NEEDED + SPNEGO token holding the AP-REQ
    C->>G: GET / with Authorization: Negotiate (AP-REQ), same connection
    Note over G: connection ID, decode, channel bindings, flags, new context
    G->>SS: AcceptSecurityContext(token, channel bindings)

    opt Only if SSPI needs another leg (HTTP/1.1 only)
        SS-->>G: SEC_I_CONTINUE_NEEDED + continuation token
        Note over G: keep the context, keyed by connection ID, for 1 minute
        G-->>C: 401 WWW-Authenticate: Negotiate (continuation token)
        C->>CS: InitializeSecurityContext(same context, token)
        CS-->>C: next token
        C->>G: Authorization: Negotiate (next token), same connection
        G->>SS: AcceptSecurityContext(kept context)
    end

    SS-->>G: SEC_E_OK + AP-REP
    G->>SS: QueryContextAttributes: package, user@REALM
    G->>SS: DeleteSecurityContext
    Note over G: Kerberos only, domain allowed, user and domain into the request context
    G-->>C: 200 with WWW-Authenticate: Negotiate (AP-REP)
```

## Server startup

All of this runs once, before the server listens, so configuration errors show up at startup
rather than on the first login.

1. **`NewSSPIProvider`** applies and validates the options before acquiring anything, so a bad
   option leaves nothing to release. It then acquires an **inbound** credential handle for the
   `Negotiate` package (`AcquireCredentialsHandleW`, `SECPKG_CRED_INBOUND`).

   *In Windows:* the handle lives in LSASS and belongs to the account the process runs as. No key
   reaches the Go process. LSASS later decrypts service tickets with that account's long-term key,
   so the SPN clients ask for (`HTTP/host`, or `HOST/host` for a machine account) must be
   registered on this account.

2. **The authentication middleware** is built around that handle. It holds a short-lived cache
   for handshakes that need more than one leg; when an entry expires, its SSPI context is deleted.
   By default it accepts only the `Kerberos` package; `WithNTLM` lets it accept `NTLM` too.

3. **The TLS certificate.** `GetCertificateFuncExact` loads it from the Windows certificate store
   and returns a `GetCertificate` callback.

4. **`ConfigureServer`** is required. It wraps `server.ConnContext` so every accepted connection
   gets a unique, non-zero ID. With channel binding on, it also:
   - routes certificate selection through a wrapping `GetCertificate` that records the leaf
     certificate served on each connection;
   - turns TLS session tickets off, because a resumed handshake presents no certificate to record.

## Leg 0: the request without credentials gets a challenge

Chrome opens a TLS connection; with channel binding on, `gwim` records the certificate it served
on it. The first request has no `Authorization` header, because Chrome does not send a Negotiate
token until it is challenged.

The middleware first checks that the request came through a server prepared by `ConfigureServer`.
That means a connection ID, plus a certificate holder when binding is on; anything else is refused
through `OnServerNotConfigured`. A request whose session middleware already restored both username
and domain (`SetIdentity`) skips authentication here.

With no `Negotiate` header, `gwim` answers **401** with `WWW-Authenticate: Negotiate`. The
connection stays open: Go keeps it alive, and Chrome sends its retry on it.

Go's TLS server offers HTTP/2, and Chrome uses it. Chrome treats Negotiate as a per-connection
scheme, so when the challenge arrives over HTTP/2 it retries over HTTP/1.1. The token exchange
therefore normally runs over HTTP/1.1, which `gwim` needs whenever a login takes more than one leg.

## Chrome asks Windows for a ticket bound to the connection

1. **Is this host trusted?** Chrome logs in automatically only to hosts it trusts with the user's
   Windows credentials: those in the `AuthServerAllowlist` policy, or, without that policy on
   Windows, sites in the Local Intranet zone. Any other host gets no token, and the user sees
   `gwim`'s 401.
2. **The SPN.** Chrome builds `HTTP/` plus the host name, after a DNS CNAME lookup (turned off by
   `DisableAuthNegotiateCnameLookup`), and leaves the port out unless `EnableAuthNegotiatePort` is
   set. This is the name that must be registered on the server's account.
3. **The SSPI calls.** Chrome acquires an outbound `Negotiate` credential handle for the signed-in
   user and calls `InitializeSecurityContext` with the SPN. Over HTTPS it passes the
   `tls-server-end-point` channel binding of the certificate on this connection. It asks for a
   delegable ticket only for hosts in `AuthNegotiateDelegateAllowlist`; `gwim` does not need one.

   *In Windows:* the Negotiate package in LSASS chooses Kerberos for the SPN. The Kerberos SSP looks
   for a service ticket for `HTTP/host` in the logon session's cache. If there isn't one, it sends a
   **TGS-REQ** to the KDC using the cached TGT. It then builds an **AP-REQ** whose authenticator
   carries a checksum of the channel bindings, wraps it in an SPNEGO `NegTokenInit`, and returns
   `SEC_I_CONTINUE_NEEDED`.
4. **The retry.** Chrome sends the same request again with `Authorization: Negotiate <base64>` on
   the same connection.

## gwim checks the request, then hands the token to SSPI

1. **Decode.** The base64 token is decoded. An empty token is refused before it reaches SSPI
   (`OnInvalidToken`).
2. **Channel binding.** With binding on, `gwim` builds the same `SEC_CHANNEL_BINDINGS` structure the
   client built, from the certificate recorded on this connection: `"tls-server-end-point:"` plus a
   hash of the certificate (RFC 5929). If no certificate was recorded, the request is refused
   rather than accepted unbound.
3. **Flags.** `ASC_REQ_CONNECTION`. With binding on, also `ASC_REQ_REPLAY_DETECT`, plus
   `ASC_REQ_ALLOW_MISSING_BINDINGS` in `ChannelBindingWhenSupported` mode.
4. **Context.** Over HTTP/1.x, `gwim` looks for a handshake already in progress on this connection.
   On a first leg there is none, so it creates a new server context.

It then calls **`AcceptSecurityContext`** with the client's token and, when binding is on, the
channel bindings. Calls on one context are serialized by a mutex.

*In Windows:* Negotiate parses the `NegTokenInit` and passes the AP-REQ to the Kerberos SSP. The SSP:
- decrypts the ticket with the service account's key;
- checks the authenticator: its timestamp against clock skew, the replay cache, and its
  channel-binding checksum against the structure `gwim` supplied;
- builds the user's token from the PAC.

It returns `SEC_E_OK` with an SPNEGO `NegTokenResp` holding the **AP-REP**.

**On `SEC_E_OK`**, `gwim` reads:
- the security package, via `SECPKG_ATTR_NEGOTIATION_INFO`;
- the client name, via `SECPKG_ATTR_NATIVE_NAMES`, e.g. `alice@CORP.EXAMPLE.COM`.

It then deletes the context. The request is refused if:
- the package is anything other than Kerberos;
- the name has no user part or no domain;
- the domain is outside `WithAllowedDomains`.

The name is split into `alice` and `corp.example.com`, both go into the request context (`User`,
`UserDomain`), and the next handler runs. The AP-REP goes out as `WWW-Authenticate: Negotiate
<token>` on the response.

## Extra legs reuse one SSPI context on the same connection

This happens only when server SSPI returns `SEC_I_CONTINUE_NEEDED`. With Chrome it is uncommon,
because Windows puts the AP-REQ in the first token. It happens when SPNEGO needs another exchange,
most often because Negotiate fell back to NTLM. `gwim` handles every case the same way:

1. If the request is HTTP/2, or SSPI produced no token, the handshake ends and the request is
   refused.
2. Otherwise `gwim` keeps the context for up to 1 minute, keyed by the connection's ID, and answers
   **401** with `WWW-Authenticate: Negotiate <token>`.
3. Chrome sees a challenge that carries a token, so it continues the same handshake: it calls
   `InitializeSecurityContext` on its existing context and sends the result on the same keep-alive
   connection.
4. `gwim` finds the kept context by connection ID and calls `AcceptSecurityContext` on it again. This
   repeats until `SEC_E_OK`, then finishes as above.

**The connection must stay the same.** A continuation token that arrives on a different connection
(a proxy that doesn't keep the client's connection, say) finds no handshake in progress. SSPI then
rejects it, and the login fails.

**When Negotiate falls back to NTLM, the login is refused.** If Chrome's SSPI can't get a ticket for
the SPN (the SPN isn't registered, the host name is wrong, or no domain controller is reachable),
Negotiate falls back to NTLM inside SPNEGO. NTLM takes two legs, so it runs through the
continuation, then fails the Kerberos-only check. Chrome receives 401 "Authentication Failed" with no
new challenge and shows it. Fix the SPN, or serve such clients with `WithNTLM`.

## Cleanup

- **Success or error.** Every path that ends a handshake deletes its SSPI context
  (`DeleteSecurityContext`). Releasing is safe to reach twice.
- **Abandoned handshakes.** If the client never sends the next leg, the kept context expires and is
  deleted.
- **Concurrent use.** A request that finds its context already released is refused rather than using
  a freed handle.
- **Internal checks.** A failed internal contract check is reported through `OnInternalError`, and
  the request is refused rather than crashing the handler.

## What changes because the client is Chrome

- **The AP-REP on the 200 is not checked.** Chrome reads `WWW-Authenticate` only from 401
  responses, so the mutual-authentication token `gwim` sends with a successful response is ignored.
  The server's identity rests on TLS certificate validation. (`gwim`'s own `NewNegotiateTransport`
  does verify the token when one is sent.)
- **Every request without a session costs a 401.** Chrome doesn't send Negotiate tokens before
  being challenged, and `gwim` keeps no per-connection login. Every request without a restored
  identity is challenged first. Store `User` and `UserDomain` in a session and restore them with
  `SetIdentity`, as [`examples/sec-win-server`](../examples/sec-win-server/main.go) does.
- **Channel binding works with Chrome.** Chrome sends the `tls-server-end-point` binding over HTTPS,
  so `ChannelBindingRequired` accepts it. TLS must end in the `gwim` process: behind a proxy that
  terminates TLS, Chrome binds to the proxy's certificate and the login is refused.
- **Most "Chrome won't log in" problems happen before `gwim`.** Usually the host isn't in the
  Intranet zone or the allowlist, or the CNAME-resolved host name has no SPN on the server's
  account. Both show up as a bare 401 in Chrome, or as the NTLM refusal above, not as a Kerberos
  error from `gwim`.
