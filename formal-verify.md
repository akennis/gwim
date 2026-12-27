# Formal verification of gwim

This document describes the effort to move gwim from *tested* toward
*formally verified*: what is claimed, what is assumed, which tools establish
each claim, and how the pieces fit together. The concrete work items are in
[formal-verify-backlog.md](formal-verify-backlog.md).

## Why, and what is realistic

gwim is security code: it decides who a request belongs to, and whether a
service's own credentials leave the process. The runtime contracts in
`internal/contract` check its correctness conditions on every execution that
happens. Formal verification aims to show they hold on *every* execution that
*could* happen.

The whole stack cannot be verified. Kerberos is carried out by Windows SSPI
and the domain controller, and SSPI is closed source. gwim never touches a
Kerberos key or ticket. The verification target is therefore gwim's own
logic, proved **relative to explicit, written assumptions** about the layers
beneath it. Those assumptions are tested as far as they can be, and the parts
of the stack that are already formally studied (Kerberos itself) are cited
rather than redone.

The goal is an **assurance case**: a short list of top-level claims, each
backed by named evidence (a model-checked specification, a protocol proof, a
code-level proof, tests) and by the assumptions it rests on.

## Trust boundary

| Layer | Status | Treatment |
|---|---|---|
| gwim Go code | In scope | Verified: model checking, protocol proofs, code proofs |
| `github.com/alexbrainman/sspi`, `go-ldap`, `certtostore` | Trusted, thin | Reviewed; the surface gwim uses is pinned in the assumptions document |
| Windows SSPI (Negotiate, Kerberos, NTLM packages) | Trusted, closed | Assumed to follow its documented contract; checked by fault injection and conformance tests |
| Kerberos V5 protocol | Trusted, formally studied | Cite existing analyses (e.g. Blanchet, Jaggard, Scedrov, Tsay, CryptoVerif proofs of Kerberos, 2008; Cervesato et al., *Breaking and fixing public-key Kerberos*, 2008) |
| TLS stack and certificate validation | Trusted | Assumed sound; channel binding semantics taken from RFC 5929 |
| Active Directory | Trusted | Assumed to answer searches faithfully; outages modelled as failures |
| Go runtime, `unsafe` | Trusted | `unsafe` surface minimised and run under `checkptr` |
| `net/http` server plumbing (`ConnContext`, connection contexts reaching `GetCertificate` and handlers) | Trusted | Assumed to run `ConnContext` once per connection before any of its requests; `ConfigureServer`'s postconditions and the per-request configuration check guard its use |
| `gokrb5` (development-only module `integration_tests/krb5multileg`) | Test tooling | Not part of gwim; used only to drive real SSPI with hand-built SPNEGO/Kerberos tokens. Its own correctness matters only for the evidence it produces, and its protocol code is checked offline against a simulated acceptor |

Every assumption gets an ID (`A-SSPI-1`, `A-TLS-2`, …) in
`docs/verification/assumptions.md`. Every proof states the IDs it depends on.

## Claims

These are the properties the effort sets out to establish. Each maps to
existing runtime contracts, so the specifications and the code share one
vocabulary.

| ID | Claim | Primary evidence |
|---|---|---|
| **C1** | **Fail closed.** No request reaches the next handler unless it arrived on a server prepared by `ConfigureServer` (a non-zero connection ID, and with channel binding on a certificate holder), SSPI completed a context with the expected package, the principal has a non-empty user and domain, and the domain passes the allow-list. Every other path answers the request itself; a request on an unprepared server is refused before SSPI is called, restored identities included. | TLA+ server model; Gobra proof of the decision function; `FuzzKerberosAuthnIdentity`; `TestMiddlewares_RefuseUnconfiguredServer`, `TestMiddlewareRefusesUnconfiguredServer`, `TestConfigureServer_TwoProvidersOnOneServer` |
| **C2** | **Credentials stay home.** Outbound tokens are sent only to allowed hosts, only over https unless explicitly allowed, and never on a redirect elsewhere. | TLA+ client model; Gobra proof of `mayAuthenticate` |
| **C3** | **No relay under binding.** With `ChannelBindingRequired`, a token obtained by a malicious server cannot be used to authenticate to a gwim server. The exact weakening under `ChannelBindingWhenSupported` is characterised. | Tamarin model of HTTP Negotiate + TLS + channel binding; live enforcement matrix against AD (see *Observed behaviour*) |
| **C4** | **Bound to the right connection.** An outbound token that carries channel bindings is sent only on the connection whose certificate it carries. | TLA+ client model; Tamarin model |
| **C5** | **Mutual authentication.** A response is returned to the caller only if the server's final token, when present, completed the security context. | TLA+ client model |
| **C6** | **Exactly-once release.** Every SSPI context, LDAP connection and certificate source is released exactly once and never used after release. | TLA+ models of handshake sessions, LDAP pool, cert refresh |
| **C7** | **Bounded directory load.** At most `MaxConcurrentLookups` lookups are in flight, and an abandoned caller starts no new dial or search batch. | TLA+ LDAP model |
| **C8** | **Monotonic certificate rotation.** The served certificate's expiry never decreases, and no refresh runs after `Close`. | TLA+ cert model |
| **C9** | **Identity scoping.** The groups and attributes attached to a request belong to the account in the authenticated domain, never to a same-named account of another domain. | TLA+ server+LDAP model; Gobra proofs of `SplitPrincipal` and domain checks |

## Approach: four layers

### Layer 1 — Assumptions and conformance

Write the assumptions down, then test the ones that can be tested:

- **SSPI contract model.** An abstract state machine for
  `AcceptSecurityContext` / `InitializeSecurityContext`: states, return codes,
  output buffer behaviour, channel-binding checks. Derived from the Win32
  documentation and the SAL annotations in `sspi.h`.
- **Fault injection.** Wrappers around the existing seams
  (`serverContext`, `clientSecurityContext`,
  `ldapClient`, `winCertStore`) that enumerate every documented status code at
  every leg. The state space is small enough to cover exhaustively, which
  makes this bounded model checking by testing.
- **Conformance traces.** Run real SSPI (NTLM over loopback; Kerberos
  across machines with the existing integration harness and with
  `integration_tests/krb5multileg`), record the traces, and check them against
  the contract model. `krb5multileg` builds its SPNEGO and Kerberos tokens
  itself, so it can drive the server's SSPI through sequences no ordinary
  client produces: no optimistic token, a non-preferred mechanism with a
  mechListMIC exchange, missing or wrong channel bindings, replays, tickets
  for other services.
- **`unsafe` audit.** Minimise and document every `unsafe` conversion; run
  the suite under `-gcflags=all=-d=checkptr`.

### Layer 2 — State machines in TLA+

Model the concurrent, stateful parts of gwim in TLA+ (PlusCal where it reads
better) and check them with TLC at small bounds; Apalache can be added for
larger or unbounded checks. Four specifications:

1. Inbound handshake: server configuration (prepared by `ConfigureServer`
   or not, with or without certificate capture), session cache keyed by
   connection ID, eviction, HTTP/1 vs HTTP/2, concurrent requests on one
   connection, restored identities, SSPI continuations that carry a
   KRB-ERROR rather than a mechanism token.
2. Outbound handshake: legs, NTLM fallback, mutual authentication, the
   `GotConn` binding of the first token, allowed hosts.
3. LDAP group lookup: pool, semaphore, retry on stale connection, `Close`,
   context cancellation.
4. Certificate refresh: cache, publish, retire, `Close`.

The invariants are the runtime contracts, stated once more as TLA+
predicates. **Trace validation** connects specifications to code: tests
emit state-transition logs, and a checker confirms each log is a behaviour of
the specification.

### Layer 3 — The protocol composition in Tamarin

gwim's security claims about relay depend on how HTTP Negotiate (RFC 4559),
SPNEGO, the Kerberos AP exchange (abstracted, per the cited proofs), TLS and
`tls-server-end-point` channel binding (RFC 5929) compose. Model this in
Tamarin (ProVerif as an alternative) with a Dolev–Yao attacker that can run a
malicious TLS server the victim trusts for its own name. Prove C3 and C4,
and let the tool produce the attack traces for the modes that are weaker by
design. Specific questions:

- Does `ChannelBindingRequired` exclude relay outright?
- What exactly does `ChannelBindingWhenSupported` admit?
- Is the NTLM fallback's binding (to the certificate seen on the previous
  response) ever exploitable, or only a source of spurious failures?
- Does disabling TLS session resumption, as `ConfigureServer` (with channel binding on) does,
  close the resumption issues of the *Triple Handshakes* family (Bhargavan et
  al., 2014) for `tls-server-end-point`?

### Layer 4 — Code-level proofs with Gobra

Gobra (ETH Zürich, built on the Viper infrastructure) verifies Go code
against `requires` / `ensures` / `invariant` annotations; the
`contract.Require` / `Ensure` / `Invariant` calls translate directly. It
cannot reason through cgo, `unsafe` or SSPI, and supports a subset of Go, so
it is aimed at a **pure functional core**:

- `SplitPrincipal`, `NormalizeUsername`, `ServerAuthOptions.domainAllowed`
- `canonicalHost`, `spnHost`, `ClientTransport.mayAuthenticate`
- `createChannelBindings` (layout), `sspiToken`, `checkNegotiateStep`
- `clientAuthChallenge`, `domainRootDN`, `dnsNameOfRootDN`, `domainSet`
- the middleware decision functions (see below)

**The enabling refactor.** Each middleware currently interleaves its
decision with effects (writing headers, calling handlers, touching the
cache). Extracting each decision into a pure function — inputs: header,
binding state, SSPI step result, configuration; output: an action such as
*refuse with handler X*, *challenge with token T*, *hand on identity (u, d)*
— gives one artefact that is model-checked in TLA+, proved in Gobra and
fuzzed. The handlers become thin shells that perform the action.

### Observed behaviour (conformance evidence to date)

Live runs of `integration_tests/krb5multileg` against a gwim server on
Windows with an Active Directory domain controller (December 2026) settled
these behaviours of SSPI, which the models take as assumptions:

- **Multi-leg Negotiate.** A `NegTokenInit` with no optimistic token is
  answered `accept-incomplete` naming Kerberos, and the AP-REQ is accepted on
  the next leg of the same connection. With a non-preferred mechanism listed
  first, both sides exchange a mechListMIC and the login takes three legs.
- **Channel binding enforcement**, one- and multi-leg:

  | Client sends | `Off` | `WhenSupported` | `Required` |
  |---|---|---|---|
  | correct binding | accept | accept | accept |
  | no binding, no `KERB_AP_OPTIONS_CBT` | accept | accept | refuse |
  | no binding, claims `KERB_AP_OPTIONS_CBT` | accept | refuse | refuse |
  | binding for another certificate | accept | refuse | refuse |

  This is the concrete answer to "what does `WhenSupported` admit": exactly a
  client that neither binds nor claims to; Tamarin should reproduce it.
- **Replay.** An AP-REQ the server has accepted is refused when sent again,
  on the same connection or a new one, under `Required` and under `Off`.
  Windows' Kerberos replay detection does not depend on gwim passing
  `ASC_REQ_REPLAY_DETECT`, which it does only with binding on.
- **Wrong service.** A valid ticket for another service is refused with
  `KRB_AP_ERR_MODIFIED`. SSPI returns it as a continuation
  (`SEC_I_CONTINUE_NEEDED`, a KRB-ERROR as the output token), so the
  middleware answers 401 `accept-incomplete` and keeps the context until the
  session cache evicts it. Nothing is authenticated; the retained context is
  the open question below.

## Tooling and repository layout

```
docs/verification/
  assumptions.md            trust boundary and assumption IDs
  assurance-case.md         claims → evidence → assumptions
  sspi-contract.md          abstract SSPI model
spec/tla/                   TLA+ specifications and TLC configurations
spec/tamarin/               Tamarin theories and proof scripts
internal/...                Gobra annotations live beside the code (//@ comments)
```

- TLA+ Toolbox or the `tla2tools.jar` CLI; Apalache optional.
- Tamarin prover (Linux/WSL); ProVerif as a fallback.
- Gobra (JVM-based; runs in WSL).
- CI: TLC and Gobra runs on Linux runners, alongside the existing Windows
  test job. Tamarin proofs are checked in with their proof scripts and
  re-run on change, since they can be slow.

## Relation to the runtime contracts

The two efforts reinforce each other:

- Runtime contracts stay in the code after verification. They guard the
  assumptions that formal work cannot discharge (SSPI's behaviour, the
  directory's answers) and protect against drift between proof and code.
- Each runtime contract becomes a candidate invariant or postcondition in the
  specifications; any contract that cannot be stated cleanly there is a sign
  the code's intent is unclear.
- Anything the specifications find is fixed in code first, with a runtime
  contract and a regression test, then re-checked.

## Phasing

| Phase | Content | Exit criterion |
|---|---|---|
| 0 | Assumptions, SSPI contract model, fault injection, `checkptr` | Every assumption has an ID; every documented status code is exercised at every leg |
| 1 | Decision-function refactor; TLA+ model of the inbound handshake | C1 and C6 (inbound) checked by TLC; trace validation running on the unit tests |
| 2 | TLA+ models of outbound, LDAP and cert refresh | C2, C4–C8 checked by TLC |
| 3 | Tamarin channel-binding model | C3 proved for `Required`; attacks for weaker modes documented |
| 4 | Gobra on the pure core | Pure-core functions and decision functions verified in CI |
| 5 | Assurance case assembled | Every claim lists its evidence and assumptions; README links to it |

Phases 0–2 deliver most of the value. Phase 3 is the most likely source of a
protocol-level finding.

## Non-goals

- Verifying SSPI, the Kerberos KDC, NTLM or TLS themselves.
- Proving liveness against an adversarial network; availability is handled
  by timeouts and caps, and only checked as bounded-progress properties.
- Verifying the examples or the integration test harness.
- Side channels (timing, cache) and denial of service beyond C7.

## Open questions

- **Restored identities and the allow-list.** A request carrying a restored
  identity (`SetIdentity`) skips the SSPI middleware, including the
  `WithAllowedDomains` check. Is a session created before an allow-list change
  meant to survive it? The inbound model must encode one answer.
- **`ChannelBindingWhenSupported`.** The live matrix above shows what it
  admits: clients that neither bind nor claim to. Once Tamarin confirms that
  this is the whole weakening, should the documentation recommend `Required`
  wherever clients allow it?
- **NTLM fallback binding source.** If the model shows the previous-response
  certificate can differ from the connection carrying the NTLM leg, should
  the fallback bind in `GotConn` like the Kerberos path?
- **Contexts kept after a KRB-ERROR continuation.** SSPI hands back a
  rejected AP-REQ as a continuation carrying a KRB-ERROR. The middleware keeps
  that context for the connection until eviction, though for errors such as
  `KRB_AP_ERR_MODIFIED` no further leg can succeed. Should it drop the context
  at once (cheaper, simpler C6), or keep it so that recoverable errors such as
  `KRB_AP_ERR_SKEW` can be retried?
- **Relying on default replay detection.** Replays are refused in every mode,
  but under `ChannelBindingOff` only because Windows checks by default. Should
  gwim pass `ASC_REQ_REPLAY_DETECT` in every mode, so the property no longer
  rests on an unrequested default?
