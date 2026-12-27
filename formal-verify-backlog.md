# Formal verification backlog

Concrete tasks for the effort described in
[formal-verify.md](formal-verify.md). Claim IDs (C1–C9) refer to that
document. Each task lists what to produce, where, what "done" means, and what
it depends on. Estimates are focused working days for one person familiar
with the codebase.

Status values: `todo`, `doing`, `done`, `blocked`.

---

## Phase 0 — Assumptions and conformance

### FV-0.1 Write the assumptions document
- **Status:** todo · **Estimate:** 2d · **Depends on:** —
- **Produce:** `docs/verification/assumptions.md`.
- **Content:** one entry per assumption, with ID, statement, source (Win32
  documentation page, RFC section, paper), how it is checked (test, review,
  cited proof, none), and which claims depend on it. At least:
  - `A-SSPI-*`: return codes of `AcceptSecurityContext` /
    `InitializeSecurityContext` and what each implies; `BufferSize` never
    exceeds the buffer supplied; `QueryContextAttributes` name pointers are
    non-nil on `SEC_E_OK`; `SECBUFFER_CHANNEL_BINDINGS` is checked when
    supplied; `ASC_REQ_ALLOW_MISSING_BINDINGS` semantics (observed: admits
    a client that neither binds nor sets `KERB_AP_OPTIONS_CBT`); Negotiate
    reports the package it settled on; a `NegTokenInit` without an optimistic
    token yields `SEC_I_CONTINUE_NEEDED`; a rejected AP-REQ may come back as
    `SEC_I_CONTINUE_NEEDED` with a KRB-ERROR as the output token.
  - `A-KRB-*`: Kerberos AP exchange authenticates the client principal and,
    with mutual auth, the service (cite the CryptoVerif work); the acceptor
    refuses a replayed authenticator whether or not `ASC_REQ_REPLAY_DETECT`
    is passed (observed); a ticket for another service fails with
    `KRB_AP_ERR_MODIFIED` (observed).
  - `A-TLS-*`: certificate validation; meaning of `tls-server-end-point`;
    resumed handshakes present no certificate.
  - `A-HTTP-*`: net/http passes the connection context to `GetCertificate`;
    `ConnContext` runs once per connection, before any of its requests, so
    the IDs `ConfigureServer` assigns are unique and present on every request;
    HTTP/1.x carries one request at a time per connection; `GotConn` runs
    before the request is written.
  - `A-LDAP-*`: per-operation timeout bounds every call; a search that
    returns is a faithful answer.
- **Done when:** every runtime contract that guards an external behaviour
  names the assumption it protects, in a comment or in the document.

### FV-0.2 Abstract SSPI contract model
- **Status:** todo · **Estimate:** 2d · **Depends on:** FV-0.1
- **Produce:** `docs/verification/sspi-contract.md`, and a Go reference model
  in `internal/auth/sspimodel_test.go` implementing the same state machine
  (states: *fresh*, *continuing*, *complete*, *failed*, *released*;
  transitions labelled by status code and buffer effects).
- **Done when:** the model covers every code the code under test switches on
  (`SEC_E_OK`, `SEC_I_CONTINUE_NEEDED` - with a mechanism token or with a
  KRB-ERROR as output, `SEC_I_COMPLETE_NEEDED`,
  `SEC_I_COMPLETE_AND_CONTINUE`, `SEC_E_UNSUPPORTED_FUNCTION`, any other
  error), and FV-0.3 uses it as its oracle. The behaviours recorded under
  *Observed behaviour* in `formal-verify.md` are transitions of the model.

### FV-0.3 Exhaustive SSPI fault injection
- **Status:** todo · **Estimate:** 3d · **Depends on:** FV-0.2
- **Produce:** table-driven tests that drive each middleware and the client
  transport with mock contexts enumerating every status code, output length
  (0, normal, > buffer) and name/package result at every leg, up to
  `maxClientAuthLegs` legs.
- **Seams:** `kerberosProvider` / `kerberosServerContext`,
  `ntlmProvider` / `ntlmServerContext`, `clientSecurityProvider` /
  `clientSecurityContext`, `channelBoundProvider`.
- **Also enumerate:** the server's configuration on each request - no
  connection ID, an ID without a certificate holder, an ID with an empty
  holder (plain HTTP), an ID with a recorded certificate - against each
  channel binding mode.
- **Done when:** for every enumerated sequence, the test asserts C1 (or C5 for
  the client), that every context is released exactly once, and that no
  contract violation is raised; the run is part of `go test ./...`.

### FV-0.4 Real-SSPI conformance traces
- **Status:** todo · **Estimate:** 3d · **Depends on:** FV-0.2
- **Produce:** a recording wrapper around `sspiKerberosContext`,
  `sspiNtlmContext`, `spnegoCBTContext` and `ntlmCBTContext` (build tag
  `gwim_trace`) that logs (call, inputs summary, status, output length); a
  checker that replays logs against the FV-0.2 model.
- **Runs:** NTLM over loopback locally; Kerberos across machines with the
  `integration_tests` harness (Windows SSPI client) and
  `integration_tests/krb5multileg` (hand-built tokens; see FV-0.6).
- **Done when:** traces from both packages, with and without channel binding,
  conform to the model; any deviation is either a model fix or a recorded
  assumption violation.

### FV-0.5 `unsafe` audit and `checkptr`
- **Status:** todo · **Estimate:** 1d · **Depends on:** —
- **Scope:** `authn_negotiate.go` (`GetUsername`, `PackageName`,
  `getSSPIUsername`), `internal/cert/store.go`
  (`CertsMatching`).
- **Produce:** replace the fixed-size array casts (`(*[2 << 20]uint16)`,
  `(*[1 << 10]uint16)`) with a bounded NUL scan via `unsafe.Slice`; document
  each remaining `unsafe` use with the assumption it relies on.
- **Done when:** a CI step runs the unit tests with
  `-gcflags=all=-d=checkptr`, and each `unsafe` site has a comment naming
  its assumption ID.

### FV-0.6 Live Kerberos conformance tests from a non-Windows client
- **Status:** done (December 2026) · **Estimate:** — · **Depends on:** —
- **Produced:** `integration_tests/krb5multileg`, a separate Go module so its
  `gokrb5` dependency stays out of gwim. Offline tests check its SPNEGO,
  channel binding, AP-REP and mechListMIC code against gokrb5's decoder and a
  simulated acceptor; live tests (build tag `integration`) cover one-leg,
  no-optimistic-token and decoy-mechanism logins, the channel binding
  enforcement matrix in every mode, replay on the same and a new connection,
  and a ticket for another service.
- **Result:** all pass against a gwim server on Windows with AD. The observed
  SSPI behaviours are recorded in `formal-verify.md` and feed FV-0.1, FV-0.2
  and FV-3.1. Not yet done: recording these runs as traces (FV-0.4).

---

## Phase 1 — Decision functions and the inbound model

### FV-1.1 Extract the inbound decision function
- **Status:** todo · **Estimate:** 4d · **Depends on:** —
- **Produce:** in `internal/auth/decide.go`, a pure function per middleware
  step, e.g.
  `decideNegotiate(in NegotiateInput) NegotiateAction` where the input is the
  server configuration (connection ID, certificate holder), header,
  restored-identity state, channel-binding result, trackability, session
  state and SSPI step result, and the action is one of
  *refuse as not configured*,
  *pass on (r)*, *challenge(token)*, *refuse(handler, err)*,
  *hand on identity(user, domain, mutualToken)*, with the accepted
  packages (Kerberos only, or Kerberos or NTLM) as part of the
  configuration. Same for the LDAP `enrich` step.
- **Rule:** the decision function performs no I/O, takes no locks and
  touches no cache; the handler executes the action.
- **Done when:** the authentication middleware is a thin shell over its
  decision function, existing tests pass unchanged, and
  `FuzzKerberosAuthnIdentity` targets the decision function directly as well.

### FV-1.2 TLA+ model: inbound handshake
- **Status:** todo · **Estimate:** 5d · **Depends on:** FV-1.1, FV-0.2
- **Produce:** `spec/tla/InboundHandshake.tla` + `.cfg`.
- **Model:** connections (HTTP/1 and HTTP/2), requests arriving concurrently
  per connection, the session cache keyed by connection ID with eviction,
  `handshakeSession` with mutex, scheme and `released`, the SSPI
  contract model as the environment, restored identities, the allow-list.
- **Model also:** servers prepared by `ConfigureServer` or not, with or
  without certificate capture; SSPI continuations that carry a KRB-ERROR.
- **Invariants:** C1 (a request is handed on only on a prepared server, with
  a completed context, the expected package, non-empty user and domain,
  allowed domain; a request on an unprepared server never reaches SSPI); C6
  (release exactly once, no `Update` after release); a challenge is only ever
  cached under the connection that received it, and connection 0 never
  carries a session.
- **Done when:** TLC passes at bounds of 2 connections × 3 requests × 3 legs,
  and deliberately broken variants (drop the empty-user check, drop
  `released`, drop the configuration check) produce counterexamples.

### FV-1.3 Trace validation for the inbound model
- **Status:** todo · **Estimate:** 3d · **Depends on:** FV-1.2
- **Produce:** test-only hooks (build tag `gwim_trace`) emitting the
  variables of `InboundHandshake.tla` at each step; a TLA+ trace spec that
  checks a log is a behaviour of the model.
- **Done when:** the logs of `authn_kerberos*_test.go`,
  `authn_ntlm*_test.go` and FV-0.3 all validate in CI.

### FV-1.4 Decide restored identities and the allow-list
- **Status:** todo · **Estimate:** 0.5d · **Depends on:** —
- **Question:** should a request with a restored identity from a domain
  outside `WithAllowedDomains` be handed on?
- **Produce:** a decision recorded in `formal-verify.md`, encoded in
  FV-1.2, and the code, docs and a regression test brought in line.

### FV-1.5 Decide what happens to a context after a KRB-ERROR continuation
- **Status:** todo · **Estimate:** 0.5d · **Depends on:** —
- **Question:** SSPI returns a refused AP-REQ as a continuation carrying a
  KRB-ERROR, and the Kerberos middleware keeps that context until eviction.
  Drop it at once, or keep it so that recoverable errors (`KRB_AP_ERR_SKEW`)
  can be retried on the next leg?
- **Produce:** a decision in `formal-verify.md`, encoded in FV-1.2, and the
  code and a regression test brought in line (the `krb5multileg`
  wrong-service test already drives this path against real SSPI).

### FV-1.6 Decide whether to request replay detection in every mode
- **Status:** todo · **Estimate:** 0.5d · **Depends on:** —
- **Question:** gwim passes `ASC_REQ_REPLAY_DETECT` only with channel binding
  on. Replays were refused live under `ChannelBindingOff` too, but only by
  Windows' default. Request it in every mode?
- **Produce:** a decision in `formal-verify.md`; if yes, the flag change,
  `TestChannelBindingMode_AcceptFlags` updated, and the `krb5multileg` replay
  test re-run in every mode.

---

## Phase 2 — Remaining state machines

### FV-2.1 TLA+ model: outbound handshake
- **Status:** todo · **Estimate:** 5d · **Depends on:** FV-0.2
- **Produce:** `spec/tla/OutboundHandshake.tla`.
- **Model:** `ClientTransport.RoundTrip` / `handshake` /
  `sendBoundFirstLeg`: allowed hosts and schemes, redirects to other hosts,
  connection selection and `GotConn` (including the transport retrying on a
  fresh connection), the bound first token, continuation legs up to
  `maxClientAuthLegs`, the NTLM fallback with `certCapture` under `mu`,
  mutual authentication.
- **Invariants:** C2, C4, C5; a context is released on every path; the
  request body is closed on every path that does not hand it to the base
  transport.
- **Done when:** TLC passes; counterexamples exist for variants that bind to a
  previously seen certificate or skip the mutual-auth completion check.

### FV-2.2 TLA+ model: LDAP group lookup
- **Status:** todo · **Estimate:** 4d · **Depends on:** —
- **Produce:** `spec/tla/GroupLookup.tla`.
- **Model:** `directory` / `pooledDirectory`: semaphore, pool with TTL,
  stale-connection retry, domain discovery under `domMu`, `put` vs `Close`
  under `mu`, `Groups` abandoning on context cancellation while the
  background lookup continues.
- **Invariants:** C6 (each connection closed exactly once or pooled, never
  both; nothing pooled after `Close`); C7 (in-flight ≤ cap; no dial or
  batch after cancellation); C9 (a lookup for domain *d* never searches when
  *d* is known foreign); error classification (every error is connection,
  lookup or context).
- **Done when:** TLC passes at 3 concurrent lookups, cap 2, pool size 2.

### FV-2.3 TLA+ model: certificate refresh
- **Status:** todo · **Estimate:** 2d · **Depends on:** —
- **Produce:** `spec/tla/CertRefresh.tla`.
- **Model:** `getCert` callers, the `lastAttempt` CAS, `startRefresh`,
  refresh goroutines, `publish` with CAS, `retired`, `certCloser.Close`.
- **Invariants:** C8 (served expiry non-decreasing; no refresh after `Close`
  begins); C6 (each source closed exactly once — the served one, every
  retired one, every rejected fresh one).
- **Done when:** TLC passes, and the pre-fix behaviour (unconditional
  `Swap`) yields the leak counterexample.

### FV-2.4 Trace validation for phase 2 models
- **Status:** todo · **Estimate:** 3d · **Depends on:** FV-1.3, FV-2.1–2.3
- **Done when:** the unit tests of `authn_client_*`, `authz_ldap_*` and
  `internal/cert` validate against their models in CI.

---

## Phase 3 — Protocol composition

### FV-3.1 Tamarin model: Negotiate over TLS with channel binding
- **Status:** todo · **Estimate:** 8d · **Depends on:** FV-0.1
- **Produce:** `spec/tamarin/negotiate_cbt.spthy`.
- **Roles:** client, gwim server, KDC (AP exchange abstracted per
  `A-KRB-*`), malicious server; TLS abstracted as server-authenticated
  channels keyed by certificate.
- **Lemmas:**
  - *no_relay_required*: under `ChannelBindingRequired`, if the gwim server
    accepts identity *u*, then *u* sent that token on a TLS channel to the
    gwim server's certificate (C3).
  - *bound_to_channel*: a bound token verifies only against its channel's
    certificate (C4).
  - *mutual_auth*: a client that accepts the final token was talking to the
    holder of the service key.
  - *when_supported_attack*: an executable attack trace under
    `ChannelBindingWhenSupported` with a client that sends no binding and no
    `KERB_AP_OPTIONS_CBT`, and no attack for one that claims it - matching
    the live matrix in `formal-verify.md`.
  - *no_replay*: under assumption `A-KRB-*` (replay cache), an accepted
    AP-REQ authenticates at most one request.
- **Done when:** lemmas proved (or attacks found and reported), proofs
  reproducible from a script in CI or a documented manual run.

### FV-3.2 NTLM fallback binding analysis
- **Status:** todo · **Estimate:** 3d · **Depends on:** FV-3.1, FV-2.1
- **Question:** `ntlmWithCBTProvider` binds to the certificate captured on
  the previous response, not the connection the NTLM leg travels on. Can a
  network attacker exploit that, or does it only cause spurious failures?
- **Produce:** an extension of FV-3.1 covering the fallback, and either a
  proof or a counterexample. On a counterexample: change the fallback to bind
  in `GotConn` like the Kerberos path, add a runtime contract and a test.

### FV-3.3 TLS resumption and the server-side binding
- **Status:** todo · **Estimate:** 2d · **Depends on:** FV-3.1
- **Question:** with session tickets disabled by `ConfigureServer` (channel
  binding on; internally `ConfigureServerCertCapture`),
  are the resumption attacks of the *Triple Handshakes* family excluded for
  `tls-server-end-point`? What if a caller re-enables tickets after calling
  it?
- **Produce:** model extension and, if needed, a runtime check (for example
  in the middleware: refuse binding when the connection was resumed).

---

## Phase 4 — Code-level proofs

### FV-4.1 Gobra toolchain spike
- **Status:** todo · **Estimate:** 2d · **Depends on:** —
- **Produce:** Gobra running in WSL and a CI job on a Linux runner; one
  verified function (`sspiToken`) with annotations beside the code.
- **Done when:** the job fails when an annotation is broken, and the Windows
  build tags and imports the verified files need are handled (split pure
  code into files without Windows-only imports if necessary).

### FV-4.2 Verify the pure core
- **Status:** todo · **Estimate:** 6d · **Depends on:** FV-4.1
- **Functions and properties:**
  - `SplitPrincipal`: outputs lower-cased; user never contains `@`; the
    `user@realm` and `DOMAIN\user` splits as documented.
  - `ServerAuthOptions.domainAllowed`: empty domain never allowed with a
    non-empty list; blank list entries never match.
  - `canonicalHost`, `spnHost`, `mayAuthenticate`: nil URL refused; only
    https (or http when allowed); host in the allow-list.
  - `createChannelBindings`: header offset 32, length = header + 21 + digest,
    digest length ∈ {32, 48, 64}.
  - `checkNegotiateStep`, `sspiToken`, `clientAuthChallenge`,
    `domainRootDN`, `dnsNameOfRootDN`, `domainSet`, `extraUserAttributes`.
- **Done when:** each listed function verifies in CI with its contract
  stated as Gobra pre/postconditions mirroring the runtime contracts.

### FV-4.3 Verify the decision functions
- **Status:** todo · **Estimate:** 5d · **Depends on:** FV-1.1, FV-4.2
- **Produce:** Gobra proofs that `decideNegotiate` hands on an
  identity only when C1's conditions hold, and that `enrich`'s decision
  satisfies C9.
- **Done when:** verified in CI; the TLA+ model of FV-1.2 references the same
  action vocabulary, so a change to one shows up in the other.

---

## Phase 5 — Assurance case

### FV-5.1 Assemble the assurance case
- **Status:** todo · **Estimate:** 2d · **Depends on:** phases 0–4
- **Produce:** `docs/verification/assurance-case.md`: for each claim C1–C9,
  its evidence (spec, lemma, proof, tests with paths), the assumptions it
  rests on, and known gaps.
- **Done when:** the README's "Runtime Contracts" section links to it, and
  every evidence item is reproducible from a documented command.

### FV-5.2 Keep it honest in CI
- **Status:** todo · **Estimate:** 2d · **Depends on:** FV-5.1
- **Produce:** CI jobs for TLC (all specs), trace validation, Gobra, and a
  scheduled Tamarin run; a check that every `contract.*` call in non-test
  code is referenced by a spec invariant, a Gobra annotation or an explicit
  "runtime only" note in the assurance case.

---

## Cross-cutting

### FV-X.1 Keep runtime contracts and specs in step
- **Status:** todo · **Estimate:** ongoing
- **Rule:** a change to a runtime contract updates the matching TLA+
  invariant or Gobra annotation in the same change, and vice versa.

### FV-X.2 Findings workflow
- **Status:** todo · **Estimate:** ongoing
- **Rule:** a counterexample from any tool is first reproduced as a failing Go
  test, then fixed, then guarded with a runtime contract, then re-checked by
  the tool that found it. Record each in the assurance case's "findings"
  section.

## Summary

| Phase | Tasks | Estimate |
|---|---|---|
| 0 | FV-0.1 – FV-0.6 | 11d (FV-0.6 done) |
| 1 | FV-1.1 – FV-1.6 | 13.5d |
| 2 | FV-2.1 – FV-2.4 | 14d |
| 3 | FV-3.1 – FV-3.3 | 13d |
| 4 | FV-4.1 – FV-4.3 | 13d |
| 5 | FV-5.1 – FV-5.2 | 4d |
| **Total** | | **≈ 68.5d** |

Recommended first sprint: FV-0.1, FV-0.5, FV-1.4, FV-1.5, FV-1.6, then
FV-1.1 — they need no new tooling and unblock everything else.
