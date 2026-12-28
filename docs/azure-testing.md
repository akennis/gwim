# Testing gwim in Azure

gwim's most important behaviour only exists inside a Windows domain: Kerberos
tickets, SPNs, LDAP group lookups and channel binding. This lab builds a small,
real Active Directory domain in Azure, runs the integration tests in it, and
deletes it.

- [Overview](#overview)
- [Quick start](#quick-start)
- [Cost and cleanup](#cost-and-cleanup)
- [How the test stack works](#how-the-test-stack-works): what runs on which machine, and why
- [How the script works](#how-the-script-works): what `gwim-it.ps1` does, step by step
- [Running in GitHub Actions](#running-in-github-actions)
- [Adding tests and suites](#adding-tests-and-suites)
- [Troubleshooting](#troubleshooting)

Everything described here lives in
[`integration_tests/azure`](../integration_tests/azure). The other ways to run
the integration tests, on machines you already have, are in the
[main README](../README.md#integration-testing).

## Overview

```mermaid
flowchart LR
    dev["Your machine<br/>gwim-it.ps1"]
    subgraph rg["Resource group gwim-it-NAME"]
        blob[("Storage account<br/>binaries in, logs out")]
        subgraph net["Private network 10.10.0.0/24"]
            dc["dc01<br/>AD, DNS, LDAPS"]
            web["web01<br/>gwim servers"]
            cli["cli01<br/>Windows tests"]
            lnx["lnx01<br/>Linux tests"]
            brw["brw01<br/>Edge"]
        end
    end
    dev -->|"Bicep and Run Command"| net
    dev <--> blob
    blob <--> net
    cli -->|"NTLM and Kerberos"| web
    lnx -->|"multi-leg Kerberos"| web
    brw -->|"Kerberos from Edge"| web
    web -->|"LDAPS"| dc
    cli -->|"tickets and LDAPS"| dc
    lnx -->|"tickets"| dc
    brw -->|"tickets"| dc
```

Five virtual machines make up the lab. [Bicep](../integration_tests/azure/infra)
templates describe the Azure resources, PowerShell and Bash
[scripts](../integration_tests/azure/scripts) configure the machines, and
[`gwim-it.ps1`](../integration_tests/azure/gwim-it.ps1) runs it all.

The design follows from a few goals:

| Goal | How it is met |
|---|---|
| Test the real thing | A real forest, real SSPI and real tickets. Entra ID offers no SPNs or LDAP for a server like gwim, so it cannot stand in |
| Cost nothing when idle | Everything is in one resource group, and teardown deletes the group |
| Test uncommitted code | Binaries are built from your working copy and uploaded |
| Expose nothing | No VM has a public address or an open inbound port |
| Never pass by accident | A skipped test counts as a failure |

## Quick start

**You need**

- An Azure subscription that is not a free trial, on which you are Owner or
  Contributor. Free trials are limited to 4 vCPUs.
- Quota for 10 vCPUs in one region, both in total and for the VM family: five
  VMs of 2 vCPUs each. The default size, `Standard_D2as_v4`, is in the DASv4
  family.
- PowerShell 7.2 or later, Go, and the Azure CLI.

**Run everything once**

```powershell
az login
cd integration_tests/azure
./gwim-it.ps1 all
```

`all` builds the lab, runs the tests, and deletes the lab even if something
failed.

**Work on a change**

```powershell
./gwim-it.ps1 up      # once
./gwim-it.ps1 test    # after every edit
./gwim-it.ps1 down    # when you finish
```

A successful run looks like this:

```text
  cli01: PASS ntlm             passed=9 skipped=0 exit=0
  cli01: PASS kerberos         passed=8 skipped=0 exit=0
  ...
  brw01: PASS browser-edge     passed=4 skipped=0 exit=0
  brw01: PASS browser-edge-ntlm passed=1 skipped=0 exit=0
[01:55] All suites passed
```

Each suite's full log is downloaded to `results/<name>/results/<suite>.log`, in
`integration_tests/azure`.

> [!IMPORTANT]
> The lab costs money until `down` finishes. Shutting down the VMs or closing
> the terminal does not stop the billing. See [Cost and cleanup](#cost-and-cleanup).

**Options**

| Option | Default | Meaning |
|---|---|---|
| `-Name` | `dev` | Names the lab, so several can exist at once. Pass the same name to every command |
| `-Location` | `westus3` | The Azure region. Used by `up` and `all` only |
| `-VmSize` | `Standard_D2as_v4` | The size of all five VMs. Used by `up` and `all` only |
| `-Hours` | `4` | Set by `up` and `all`: how old the lab may get before `reap` deletes it |
| `-CaptureTokens` | off | For `test`: the browser suite's server logs every Negotiate token in full, to [capture real tokens as fixtures](#capturing-real-browser-tokens). Not for routine runs |

The defaults are in the `param` block at the top of `gwim-it.ps1`, and are what
the lab is tested with. If Azure refuses the size or region, see
[Troubleshooting](#troubleshooting).

**How long it takes** (one run, December 2026, before `brw01` was added; it
joins the domain alongside `web01` and `cli01`)

| Step | Time |
|---|---|
| Network, storage and VMs | 3:15 |
| Build and upload the binaries | 0:40 |
| Create the forest | 5:40 |
| Create users and groups, including the wait for AD to start | 5:40 |
| Join the domain | 1:45 |
| Start the servers | 0:45 |
| **`up`, in total** | **about 18 minutes** |
| **`test`** | **about 2 minutes**, plus about a minute the first time, while `brw01` installs Node.js |

## Cost and cleanup

The four-VM lab cost about $0.70 an hour while it was up, at list prices in
December 2026, and the VMs were most of that. `brw01`, one more Windows VM of
the same size, adds roughly a quarter. Prices differ by region and size, so
check the [Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/)
for yours.

Nothing bills once the lab is down. Everything is in one resource group,
`gwim-it-<name>`, and `down` deletes that group and checks that it is gone.
There is no Key Vault, log workspace, saved image or Terraform state to leave
behind. Azure may create its own free `NetworkWatcherRG`.

Stopping the VMs is not enough, because the disks and the NAT gateway still
bill. If a lab is forgotten, `./gwim-it.ps1 reap` deletes every lab whose
`-Hours` have run out, whoever created it. The
[GitHub workflow](#running-in-github-actions) runs `reap` every two hours.
[Interrupted runs](#interrupted-runs) explains how a cancelled run is cleaned
up.

## How the test stack works

### The machines

| VM | Address | System | Job |
|---|---|---|---|
| `dc01` | 10.10.0.4 | Windows Server 2022 Core | Domain controller for `corp.gwim.test` (NetBIOS name `CORP`): Kerberos KDC, DNS, LDAPS |
| `web01` | 10.10.0.5 | Windows Server 2022 Core | Domain member. Runs the gwim servers |
| `cli01` | 10.10.0.6 | Windows Server 2022 Core | Domain member. Runs the Windows test suites |
| `lnx01` | 10.10.0.7 | Ubuntu 24.04 | Not in the domain. Runs the `krb5multileg` suites |
| `brw01` | 10.10.0.8 | Windows Server 2022 with Desktop Experience | Domain member. Runs the browser suite in Edge |

**Why the client and server are separate machines.** When a Windows client logs
in to a server on its own machine, Windows uses NTLM instead of Kerberos. The
Kerberos tests would never test Kerberos.

**Why there is a Linux client.** Windows clients almost always finish a Kerberos
login in one round trip. `krb5multileg` builds its own tokens to force more,
and to send wrong or missing channel bindings. See
[its README](../integration_tests/krb5multileg/README.md).

**Why the browser has a machine of its own.** Edge needs the Desktop
Experience, which Server Core lacks. Windows Server 2022 with it comes with
Edge, and needs no client licences, which a Windows 11 image in Azure would.
`cli01` stays on Server Core, which is smaller and starts faster.

### The servers on web01

Six servers run side by side, so no test has to restart one in another mode.
A seventh, on 8447, belongs to the
[certificate rotation suite](#the-certificate-rotation-suite), which starts it
itself for each run.

| Port | Program | Authentication | Channel binding | LDAP |
|---|---|---|---|---|
| 8080 | `testserver` | NTLM | off | no |
| 8081 | `testserver` | Kerberos | off | no |
| 8443 | `min-win-server` | Kerberos | required | yes |
| 8444 | `min-win-server` | Kerberos | when supported | yes |
| 8445 | `min-win-server` | Kerberos | off | yes |
| 8446 | `testserver` | Kerberos | required | no |
| 8447 | `testserver`, renewing its certificate | Kerberos | required | no |

All six serve HTTPS only, because gwim refuses to authenticate over plain
HTTP. `min-win-server`, and `testserver` on 8446, use `web01`'s certificate
(see [Certificates](#certificates)), because their clients verify it. On 8080
and 8081 `testserver` makes a self-signed certificate each time it starts,
which the `ntlm` and `kerberos` suites do not verify.

`testserver` also answers `/whoami` with the user, their domain, and the
mechanism of the token the server received; the
[browser suite](#the-browser-suite) checks it. On 8446 it also returns that
token (`-echo-token`), for the suite to replay. Every refusal's page gives the
reason and the mechanism of the token received, such as `Authentication
Failed: client authenticated with NTLM, not Kerberos [token: NTLM]`, and the
server logs the same, with the mechanism, protocol and size of each token. Only
a test server may do this: a reason can carry details of the directory.

They all run as the domain account `CORP\svc-gwim`, not as the machine:

- The SPN `HTTP/web01.corp.gwim.test` belongs to that account, so only a process
  running as it can decrypt the tickets clients send.
- The LDAP provider binds to the directory as the account its process runs as.
- The account is set to use AES keys, which the `krb5multileg` tests need.

### Certificates

`dc01` creates a throwaway root certificate and uses it to sign one certificate
for LDAPS and one for `web01`. The root is installed as trusted on every
Windows machine and handed to the Linux tests as a file, so every client
verifies TLS properly.

`web01`'s private key is stored in a CNG key provider, because gwim cannot load
keys from the older CryptoAPI providers, and `svc-gwim` is given read access to
it.

The rotation suite does not use this root: `dc01` deletes its key once `up`
has made the certificates. `rotate-certs.ps1` makes a root of its own on
`web01` for each run instead.

### Accounts and groups

All test accounts are defined in
[`directory.json`](../integration_tests/azure/directory.json). It is read twice:
once to create the accounts, and again by the tests, which compare what gwim
reports with each account's `expect` block.

| Account | What it covers |
|---|---|
| `alice` | Groups nested three deep, and the `mail` and `displayName` attributes |
| `bob` | Membership of an outer group without the inner one, and a group with a comma in its name |
| `heavy` | 120 groups: more than gwim looks up in one batch of 100, and a large Kerberos ticket |
| `carol(ext)` | A name that must be escaped in an LDAP filter |
| `dave` | A disabled account, which gwim must report as unknown |
| `erin` | A valid login from outside the users OU, which must get a 403 |

`alice`, `heavy` and `erin` have `"login": true`: the directory suite also runs
as each of them.

### The suites

| Suite | Runs on, as | Server port | Test code |
|---|---|---|---|
| `ntlm` | `cli01`, alice | 8080 | [`integration_tests`](../integration_tests) |
| `kerberos` | `cli01`, alice | 8081 | [`integration_tests`](../integration_tests) |
| `directory-alice`, `-heavy`, `-erin` | `cli01`, that user | 8443 | [`integration_tests/directory`](../integration_tests/directory) |
| `multileg-required` | `lnx01`, with alice's ticket | 8443 | [`integration_tests/krb5multileg`](../integration_tests/krb5multileg) |
| `multileg-when-supported` | `lnx01`, with alice's ticket | 8444 | same |
| `multileg-off` | `lnx01`, with alice's ticket | 8445 | same |
| `browser-edge` | `brw01`, alice, in headless Edge | 8446 | [`integration_tests/browser`](../integration_tests/browser) |
| `browser-edge-ntlm` | `brw01`, alice, in headless Edge made to fall back to NTLM | 8446 | same |
| `certrotation` | `cli01`, alice, with `rotate-certs.ps1` on `web01` | 8447 | [`integration_tests/certrotation`](../integration_tests/certrotation) |

Every test in these suites talks to the lab. Two kinds of test are left out on
purpose:

- `krb5multileg`'s offline tests, which check its own encoding and crypto with
  simulated tokens. `run-linux.sh` lists them in `-test.skip`, and `go.yml`
  runs them on every push.
- The certificate store tests in
  [`internal/cert`](../internal/cert/cert_integration_test.go). They call the
  real Windows store but need no domain, so `go.yml` runs them on every push.
  The lab still loads a real certificate from the store: `min-win-server`
  cannot start without `web01`'s.

[`integration-test-backlog.md`](../integration-test-backlog.md) lists what the
suites do not cover yet.

### The certificate rotation suite

`certrotation` checks that a running server moves to a renewed certificate on
its own, through `GetCertificateFuncExact`, and that Kerberos logins with
channel binding `required` keep working through the change and after the old
certificate expires. It needs two machines: the logins must come from `cli01`,
because Windows falls back to NTLM on loopback, but the certificate store that
changes is `web01`'s. So it has two halves, which take turns by leaving marker
blobs in `rotation/<runId>/` in the lab's storage container:

| Step | `web01` (`rotate-certs.ps1`) | `cli01` (`certrotation.test.exe`) |
|---|---|---|
| 1 | Makes a throwaway root, trusted on `web01` only, and three certificates named `gwim-rotation`: the old one, expiring in 6 minutes; the renewal, in 30 days; and a decoy for client authentication only, in 31 days. Starts `testserver -cert-refresh-retry 10s` on 8447 with the old one. | |
| 2 | | New connections get the old certificate, and a login binds to it. Opens a connection to keep. |
| 3 | Adds the renewal, with a key `svc-gwim` cannot read, and the decoy. | For 4 retry intervals, new connections still get the old certificate. |
| 4 | Lets `svc-gwim` read the renewal's key. | New connections move to the renewal within about 30 seconds, never get the decoy, and never go back. Logins bind to the renewal; a login on the kept connection still binds to the old certificate. |
| 5 | | A minute after the old certificate expires, logins still work. |
| 6 | Deletes the old certificate. | Logins still work. |
| 7 | Checks that the server process never restarted, and that its log shows exactly two certificates served: the old one, then the renewal. | |

The old certificate is inside gwim's default 7-day refresh window from the
start, so only the retry interval is shortened. The certificates have a name
of their own so that the lab's other servers, which look up `web01`'s name and
take the certificate that expires last, never pick them up. The client checks
each certificate by thumbprint and against the run's root, not by host name.

Either half leaves an `abort-*` marker when it fails, so the other stops at
once. The suite adds about 8 minutes to `cli01`'s run. `web01`'s half also
logs the server's handle count before and after step 3, where each refresh
finds the old certificate again; a steady rise there would mean a leak.

A directory suite does two kinds of check. It calls `LDAPProvider` directly for
every account, including those that cannot log in. Then it logs in to the server
as the user it runs as, using gwim's own client with mutual authentication and
channel binding, and checks the status and groups that come back.

### What happens in one Kerberos login

Take `directory-alice`:

1. A scheduled task on `cli01` starts the test as `CORP\alice`. The logon gives
   the process alice's Kerberos credentials.
2. gwim's client asks `dc01` for a ticket for `HTTP/web01.corp.gwim.test`.
3. It opens a TLS connection to port 8443 and sends the ticket, bound to the
   server's certificate.
4. The server, running as `svc-gwim`, has Windows verify the ticket and the
   binding.
5. gwim's LDAP middleware connects to `dc01` over LDAPS as `svc-gwim` and looks
   up alice's groups.
6. The server returns a page listing them, and the test compares the list with
   `directory.json`.

### The browser suite

`browser-edge` logs in the way a person in an organisation would: Edge, on a
domain member, as `CORP\alice`, to `https://web01.corp.gwim.test:8446/`. The
name matches the server's SPN, `HTTP/web01.corp.gwim.test`. Edge leaves the
port out of the SPN, so the port does not matter.

**The client is set up as an organisation would set it up.** Edge sends
Windows credentials without asking only to sites in the Local intranet zone.
`run-browser.ps1` writes what Group Policy leaves on a domain member, under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`:

| Policy | Registry |
|---|---|
| Site to Zone Assignment List: the lab's domain is in zone 1, Local intranet | `ZoneMap\Domains\gwim.test`, value `*` = 1 |
| Logon options, Intranet zone: automatic logon only in the Intranet zone | `Zones\1`, value `1A00` = `0x20000` |

Windows looks a site up by its registrable domain, the last two labels, so the
key is `gwim.test`, which covers `web01.corp.gwim.test`. A key named for the
full domain, `corp.gwim.test`, would never be consulted.

It also turns off IE Enhanced Security Configuration, which maps sites through
lists of its own on Windows Server, the way Server Manager does. Edge's
`AuthServerAllowlist` policy is left unset, so it is the zone, and nothing
else, that lets Edge send credentials.

The zone can only be checked as the user. Asked as `SYSTEM`, which runs
`run-browser.ps1`, Windows puts every site in the Internet zone, `localhost`
too. So the suite's first test checks it, as alice.

**Before the suite runs**, `run-browser.ps1` checks, and stops with a clear
message if one fails:

- `web01.corp.gwim.test` resolves through DNS to `web01`'s own A record, not an
  alias;
- the clock is within 4 minutes of `dc01`'s (Kerberos allows 5), after one
  `w32tm /resync` if needed;
- a TLS connection to port 8446 validates against the machine's trusted roots.

It installs Node.js (pinned, its SHA-256 checked) and `playwright-core` (pinned
in `package-lock.json`). Playwright drives the Edge that comes with Windows; it
downloads no browser of its own.

**The suites** run as alice through a scheduled task, like the suites on
`cli01`, so Edge has her logon's Kerberos credentials. `browser-edge` runs the
first four tests below; `browser-edge-ntlm` runs the last, alone, because it
needs a machine policy the others must not have. Their tests:

| Test | Passes when |
|---|---|
| `TestServerIsInLocalIntranetZone` | Windows, asked as alice, puts the server's URL in the Intranet zone |
| `TestWindowsLetsEdgeSendCredentials` | As alice: the policy Windows applies to the URL for using credentials (`URLACTION_CREDENTIALS_USE`) is "automatic logon only in the Intranet zone", so Edge may send them; and each setting the lab relies on is in effect: the zone map, the logon policy, IE ESC off, no `AuthServerAllowlist`, no `AuthSchemes` without Negotiate, and no `EnableAuthNegotiatePort` |
| `TestEdgeLogsInWithKerberos` | After alice's tickets are purged, headless Edge gets a 200 from `/whoami`; the server reports user `alice`, domain `corp.gwim.test` and mechanism `Kerberos`; and alice's logon now holds a ticket for `HTTP/web01.corp.gwim.test` whose client is `alice @ CORP.GWIM.TEST` |
| `TestReplayedTokenIsRefused` | The token Edge just logged in with, sent again from Node.js on a new connection, is refused, and the server read it as Kerberos |
| `TestEdgeFallbackToNTLMIsRefused` | Edge, made to fall back to NTLM, is refused, and the server reports an NTLM token. In `browser-edge-ntlm` |

`TestWindowsLetsEdgeSendCredentials` asks Windows the same question Edge asks
([`auth-policy.ps1`](../integration_tests/browser/auth-policy.ps1)), so a stale
allow-list or leftover setting fails there, rather than passing or failing
for a reason nobody sees.

A 200 alone would not prove Kerberos: Negotiate can fall back to NTLM. So the
login test checks what the server observed:

- **The mechanism**: `testserver` decodes the token it received, looking inside
  SPNEGO at the mechanism token itself: the list of mechanisms a token
  offers need not match the one it carries.
- **The domain**: a Kerberos login names the realm (`corp.gwim.test`); an NTLM
  login names the NetBIOS domain (`corp`).

and that the login came from this logon, now: the tickets are purged first, so
the service ticket afterwards is one Edge got for alice during the test. This
server also runs without `WithNTLM`, so gwim itself refuses a login that ends in
NTLM, and requires channel binding, so a pass shows that Edge bound its login to
the TLS connection.

**What must fail, fails.** The replay is sent to the same server, certificate
and channel binding, so only the server's replay protection can stop it. For
the NTLM fallback, `run-browser.ps1` sets Edge's `EnableAuthNegotiatePort`
machine policy around `browser-edge-ntlm` alone (through `before` and `after`
in `Invoke-Suites`). Edge then puts the port in the SPN, and no account has
`HTTP/web01.corp.gwim.test:8446`, so Windows gets no ticket and Negotiate falls
back to NTLM. Edge ignores the old `--enable-auth-negotiate-port` switch: only
the policy works. On Windows Server 2022 the fallback is a raw NTLM message
under the `Negotiate` scheme, not NTLM wrapped in SPNEGO, and gwim refuses it
at the first token. NTLM wrapped in SPNEGO would be refused when its handshake
finished, for its package; Edge keeps to HTTP/1.1 (`--disable-http2`) so that
it could. The test accepts either refusal, as long as the server reports an
NTLM token. This is the false green the suites guard against, made to happen,
and the server must catch it. The test checks that the policy is set first,
and afterwards that Windows got no ticket for the SPN with the port.

**When a test fails** it says why in its own log. The page `testserver` sends
with a refusal gives the reason and the token's mechanism, and the test names
the case: Edge rejected the certificate, Edge sent no credentials (the token is
`none`), the server rejected the channel binding, Edge fell back to NTLM, or
another refusal, with the server's words.

Edge runs with a fresh, regular profile each time. Playwright's usual contexts
are InPrivate, and Edge by default sends no Windows credentials from those.
Node.js runs with `--use-system-ca`, so the replay trusts the lab's root as
Windows does.

At the end, the log lists alice's tickets (`klist tickets`).

### Capturing real browser tokens

The unit tests of `testserver`'s token decoder include tokens captured from Edge
in this lab, in
[`testdata/edge-tokens.txt`](../integration_tests/cmd/testserver/testdata/edge-tokens.txt):
Edge's Kerberos login, the server's reply, and Edge's NTLM fallback, a raw NTLM
NEGOTIATE message. `TestRealEdgeTokens` checks that the decoder classifies each
one, and decodes each by its expected layout as well, so a decoder mistake
cannot pass by luck. It also takes the tokens of NTLM wrapped in SPNEGO (kinds
`ntlm-init`, `ntlm-challenge` and `ntlm-continuation`), which this lab's
Windows does not send; `mechanism_test.go` covers that case, including a token
that lists Kerberos first but carries NTLM, with built tokens.
To capture new ones, for example after an Edge or Windows change:

```powershell
./gwim-it.ps1 test -CaptureTokens
```

The 8446 server then logs every token in full, and the run downloads its log to
`results/<name>/results/web01/server-8446.log`. Lines starting
`TestServer: client token` and `TestServer: server token` hold them; copy the
ones you want into the fixture file, one per line as its header describes, and
only once the lab is deleted. The lab's
tokens are worthless once it is deleted, but they are credentials until then,
so do not capture on a lab you keep, and run `test` again without the switch
before sharing logs.

### Network access

The VMs have no public addresses, and nothing on the internet can open a
connection to them. A NAT gateway gives them outbound access, which they need to
reach the storage account, and on `lnx01` the Ubuntu package servers, and on
`brw01` nodejs.org and the npm registry.

All four machines start with Azure's DNS, so they can boot at once before the
domain exists. Joining the domain switches `web01`, `cli01` and `brw01` to
`dc01`, which forwards other names to Azure. `lnx01` uses entries in `/etc/hosts` instead.

### Secrets

Each lab gets one random password, used for the VMs' administrator and for
every account in the domain. It is kept in `.lab/<name>.json`, which git
ignores, until `down`. It reaches Azure through an environment variable that
`infra/main.bicepparam` reads, and the VM scripts as a protected Run Command
parameter, so it never appears in a file in the repository or on a command
line. In GitHub Actions it is also masked in the log.

## How the script works

### Files

| Path in `integration_tests/azure` | Purpose |
|---|---|
| `gwim-it.ps1` | The only script you run |
| `directory.json` | Accounts, groups and expected results |
| `infra/main.bicep` | Creates the resource group |
| `infra/lab.bicep` | Everything inside it: network, storage, VMs |
| `infra/main.bicepparam` | Reads the parameters from environment variables |
| `scripts/common.ps1` | Helpers, added to the start of every Windows script |
| `scripts/promote-dc.ps1`, `configure-dc.ps1` | Set up `dc01` |
| `scripts/join.ps1` | Joins `web01`, `cli01` and `brw01` to the domain |
| `scripts/configure-web.ps1` | Starts the servers |
| `scripts/run-windows.ps1`, `run-linux.sh` | Run the suites |
| `scripts/run-browser.ps1` | Sets up `brw01`'s intranet zone and Node.js, checks DNS, time and TLS, and runs the browser suite |
| `scripts/collect-logs.ps1` | Uploads `web01`'s server logs after the suites |
| `scripts/cloud-init.yaml` | Installs `kinit` and `jq` on `lnx01` |

The browser test itself is in
[`integration_tests/browser`](../integration_tests/browser): `edge-login.mjs`,
`auth-policy.ps1`, which it runs to ask Windows about credentials, and the
`package.json` and lock file that pin Playwright.

### Running scripts on the VMs

The script never connects to a VM. It gives each script to Azure's managed Run
Command, and the agent inside the VM runs it as `SYSTEM` (`root` on Linux). The
script then polls Azure until it finishes, and prints its output. Azure returns
only the last 4 KB, which is why full logs go through the storage account.

Every script receives one protected parameter, `CONFIG`: base64 JSON with the
storage address, an access token for it that lasts two hours, the lab's
password, and the addresses of `dc01` and `web01`. Those addresses are fixed in
`infra/lab.bicep` and repeated at the top of `gwim-it.ps1`, so change both
together.

Once a script's output has been read, its Run Command is deleted. Azure allows
only a few on each VM, and every call creates a new one.

### `up`

1. **Check.** Stop if a lab with this name exists.
2. **Deploy.** Generate a random password and deploy the Bicep templates. The
   five VMs are created in parallel. The password and storage account name are
   saved in `.lab/<name>.json`, which git ignores.
3. **Build.** Cross-compile the servers and tests on your machine and upload
   them with `directory.json`. The VMs need neither Go nor your source.
4. **Create the forest.** `promote-dc.ps1` makes the certificates, then promotes
   `dc01` to a domain controller. The certificates come first so that LDAPS has
   one when `dc01` restarts.
5. **Create the accounts.** After the restart, `configure-dc.ps1` waits for
   Active Directory, creates everything in `directory.json` plus `svc-gwim`, and
   checks that LDAPS works.
6. **Join.** `web01`, `cli01` and `brw01` join the domain in parallel, then
   restart.
7. **Start the servers.** `configure-web.ps1` installs the certificate, opens
   the firewall, starts the five servers, and waits until all are listening.

The script restarts the VMs itself between steps. A script that restarted its
own VM could be cut off before reporting its result.

### `test`

1. Rebuild and upload every binary, `directory.json` and the browser test.
2. Run `configure-web.ps1` again. It stops the old servers and starts the new
   ones.
3. Run `run-windows.ps1`, `run-linux.sh`, `run-browser.ps1` and
   `rotate-certs.ps1` (on `web01`) at the same time.
4. Upload `web01`'s server logs with `collect-logs.ps1`.
5. Download the logs to `results/<name>/results/<suite>.log`, and the server
   logs to `results/<name>/results/web01/`.
6. Fail if any suite failed.

`test` uses the state file that `up` saved, so run both from the same folder on
the same computer.

### Running as a domain user

A Run Command script runs as `SYSTEM`, but the servers and tests must run as
domain users. `Start-AsDomainUser` in `common.ps1` does this with a scheduled
task that has the user's password: Windows then performs a full logon, with
real Kerberos credentials. Output goes to `C:\gwim\logs\<name>.log`, and the
exit code to `<name>.exit`.

### Deciding whether a suite passed

A suite passes only if all three of these hold:

- its exit code is 0;
- at least one test passed;
- no test was skipped.

The last rule matters because gwim's Kerberos tests skip themselves when they
cannot get a ticket. That is helpful on a laptop, but here it would make a
broken lab look healthy.

The browser suite prints its results in the same format as `go test -v`, so
the same rules judge it. `Invoke-Suites`, in `common.ps1`, applies them on
`cli01` and `brw01` alike.

For a Windows suite that fails, the output also shows its last few failure
lines and test messages, before the one-line results. Azure returns only the
last 4 KB of a script's output, so the results come last. The whole log is in
`results/`.

### `down`, `all` and `reap`

- `down` cancels the lab's deployment if it is still running, deletes the
  resource group, waits until it is gone, and removes the local state. Logs in
  `results/` are kept.
- `all` is `up`, `test` and `down`. The teardown runs even after a failure.
- `reap` deletes every lab in the subscription that has outlived its `-Hours`,
  whoever created it, the same way `down` does. It is a safety net for
  forgotten labs, and only acts when it is run. It finds labs by their
  `purpose=gwim-it` tag, and leaves alone, with a warning, any such group that
  has no `expires` tag. A group it cannot delete does not stop it from deleting
  the others. See [Cost and cleanup](#cost-and-cleanup).

### Interrupted runs

Stopping `gwim-it.ps1` part way, with Ctrl+C or by cancelling a GitHub job,
can leave a lab behind. Three things keep that from lasting:

- **A deployment keeps running in Azure after `az` is stopped**, and may not
  have created the resource group yet. Deleting only the group could leave a
  lab that the deployment builds afterwards. So `down` and `reap` first cancel
  the deployment, which has the same name as the group, and wait for it to
  stop. If they can't confirm it stopped within ten minutes, because lookups
  or the cancel keep failing, they delete the group anyway, since that ends
  the cost, and then check the deployment once more. If it still may be
  running, they fail rather than report the lab gone: run `down` again later.
  A group the deployment builds again keeps its `expires` tag, so `reap`
  deletes it.
- **A teardown may already be under way.** `all` deletes the lab in a `finally`
  block, which runs on Ctrl+C. But a cancelled GitHub step is killed within
  seconds, long before the deletion finishes. A deletion that was requested
  keeps going in Azure. `down` sees a group in the `Deleting` state and waits
  for it instead of deleting it again.
- **Every lab expires.** The resource group is created with its
  `purpose=gwim-it` and `expires` tags in one step, so even a half-built lab
  has them, and `reap` deletes it once it expires.

After an interrupted local run, run `down` with the same `-Name`. Nothing else
is needed.

## Running in GitHub Actions

[`.github/workflows/azure-integration.yml`](../.github/workflows/azure-integration.yml)
has two jobs:

- **test** runs `all` when started by hand (**Actions > Azure integration > Run
  workflow**), with a lab named after the run, and uploads the logs as an
  artifact.
- **reap** runs `reap` every two hours. It is skipped until the setup below is
  done.

The test job is arranged so that a cancelled, stuck or timed-out run still
deletes its lab:

| Safeguard | What it handles |
|---|---|
| `all` has a 90-minute step limit, inside the job's 120 minutes | A hang stops that step, not the whole job, so the cleanup steps still get the remaining time |
| A second Azure login, then `down` again, both with `if: always()` | A cancelled or timed-out step. The first login cannot be renewed after GitHub's token behind it expires, which a long run may outlast |
| The lab expires after 3 hours (`-Hours 3`), longer than the job can run | A job whose cleanup steps never ran, for example because its runner was lost. `reap` deletes the lab within two hours after it expires |

A retried run gets a new lab name, so it never cleans up after the attempt
before it; the steps above and `reap` do that.

The workflow logs in to Azure with OIDC, so no secret is stored in GitHub. Its
actions are pinned to commits, because the job can create and delete resources
across the subscription.

**One-time setup**, in PowerShell:

```powershell
$sub = az account show --query id -o tsv
$app = az ad app create --display-name gwim-it --query appId -o tsv
az ad sp create --id $app
az role assignment create --assignee $app --role Contributor --scope "/subscriptions/$sub"
@{
    name      = 'github'
    issuer    = 'https://token.actions.githubusercontent.com'
    subject   = 'repo:akennis/gwim:environment:azure-integration'
    audiences = @('api://AzureADTokenExchange')
} | ConvertTo-Json | Set-Content cred.json
az ad app federated-credential create --id $app --parameters '@cred.json'
Remove-Item cred.json
```

Then create the `azure-integration` environment in the repository, limit it to
the `main` branch, and add the variables `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`
and `AZURE_SUBSCRIPTION_ID`. Contributor covers the whole subscription because
each run creates a resource group, so prefer a subscription used only for
tests.

## Adding tests and suites

### What needs a new lab

`test` picks up most changes. The rest take effect only when a lab is built.

| You changed | Run |
|---|---|
| gwim, a server, or test code | `test` |
| An `expect` block in `directory.json` | `test` |
| `run-windows.ps1`, `run-linux.sh`, `run-browser.ps1`, `configure-web.ps1` | `test` |
| The browser test, or the Playwright version in its `package.json` (then run `npm install --package-lock-only` there) | `test` |
| The list of ports in `configure-web.ps1` | `down`, then `up` (the firewall rule is created once) |
| An account or group in `directory.json` | `down`, then `up` |
| Anything in `infra/`, or any other script | `down`, then `up` |

### Rules for tests that run here

- **Test against the lab.** A test that needs no domain, server or directory
  is a unit test: put it where `go test ./...` runs it on every push.
- **Do not skip.** Use `t.Fatal` when something the test needs is missing.
- **Tag the file** `//go:build integration`, or `windows && integration` if it
  imports gwim, so that a plain `go test ./...` ignores it.
- **Take addresses as flags**, such as `-server-url`. Do not hard-code them.
- **Expect an ordinary user.** Windows tests run without administrator rights,
  in `C:\gwim`, and can write only to `C:\gwim\logs`.
- **Finish within 5 minutes.** A Windows suite is stopped after that.

### Add a test to an existing suite

| Suite | What to do |
|---|---|
| `directory-*` | Add a `Test...` function to `integration_tests/directory`. It runs once for each login user |
| `multileg-*` | Add a `Test...` function to `integration_tests/krb5multileg`, in a file tagged `integration`. It runs in all three binding modes. A test that needs no server belongs in an untagged file instead, and its name goes in the `offline` list in `run-linux.sh` |
| `ntlm`, `kerberos` | Write the function in `harness_test.go`, then add a `t.Run` line for it to `TestAuthn` in `main_test.go`: in the matching `case`, or above the `switch` for both |
| `browser-edge` | Add an `await test('TestName', async (log) => { ... })` block to `integration_tests/browser/edge-login.mjs`. Call `fail(message)` to fail. Open a page in Edge with `edgeGet(log, url)`, and explain a refusal with `diagnose(status, body)`. A test that needs other machine settings gets its own `--mode` and suite, as `browser-edge-ntlm` does |

Then run `./gwim-it.ps1 test`.

### Add an account or group

Usually this needs no new code: describe the account and what gwim should say
about it in `directory.json`.

```json
{
  "sam": "frank",
  "why": "one line saying what this account covers",
  "displayName": "Frank Example",
  "mail": "frank@corp.gwim.test",
  "memberOf": ["App-Users"],
  "login": true,
  "expect": {
    "found": true,
    "status": 200,
    "groups": ["App-Users", "App-Readers"],
    "notGroups": ["App-Admins"]
  }
}
```

| Field | Meaning |
|---|---|
| `sam` | Logon name, at most 20 characters |
| `displayName` | Also the account's name in the directory, so it must be unique |
| `memberOf` | Direct groups only. Always include it, even if empty |
| `mail` | Optional |
| `login` | Also run the directory suite as this user, as `directory-<sam>`. Use only letters, digits and hyphens in `sam` |
| `bulk` | Add the account to all the `bulkGroups` |
| `disabled` | Create the account disabled |
| `outsideOU` | Create it outside the OU that gwim searches |
| `expect.found` | Whether gwim should find the account |
| `expect.status` | HTTP status when it logs in. Required with `login` |
| `expect.groups`, `expect.notGroups` | Groups gwim must, and must not, report. Include inherited ones |
| `expect.minGroups` | The fewest groups gwim may report |

A new group goes in `groups`, with `memberOf` to nest it in others. Its scope is
`Global` unless you set `scope`; a global group cannot contain a domain local
one.

Rebuild the lab afterwards with `down` and `up`.

### Add a new Windows suite

This example adds a suite called `challenge`. It checks that a client with no
credentials is refused and is offered Kerberos.

**1. Write the test**, in `integration_tests/challenge/challenge_test.go`:

```go
//go:build integration

package challenge

import (
	"flag"
	"net/http"
	"testing"
)

var serverURL = flag.String("server-url", "", "URL of a gwim server in Kerberos mode")

func TestAnonymousIsChallenged(t *testing.T) {
	if *serverURL == "" {
		t.Fatal("-server-url is required")
	}
	resp, err := http.Get(*serverURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Negotiate" {
		t.Errorf("WWW-Authenticate %q, want Negotiate", got)
	}
}
```

**2. Build it.** In `gwim-it.ps1`, add a line to `$builds` in `Build-Binaries`:

```powershell
@{ os = 'windows'; dir = '.'; out = 'challenge.test.exe'; pkg = './integration_tests/challenge'; go = $integration }
```

**3. Run it.** In `scripts/run-windows.ps1`, add the name to the download list:

```powershell
foreach ($exe in 'integration', 'directory', 'challenge') { $null = Get-Blob "bin/$exe.test.exe" }
```

and add the suite to `$suites`:

```powershell
@{ name = 'challenge'; user = 'alice'; run = "challenge.test.exe $go -server-url https://${webFqdn}:8443/" }
```

`name` must be unique, because it also names the log and the scheduled task.
`user` can be any enabled account in `directory.json`. `run` is placed in a
batch file, so write a literal `%` as `%%`.

**4. Run** `./gwim-it.ps1 test`. The new suite appears in the output, and its log
in `results/<name>/results/`.

### Add a new Linux suite

To run `krb5multileg` in another configuration, add a line next to the other
`run` lines in `scripts/run-linux.sh`, giving the port and the server's binding
mode:

```bash
run 8446 required
```

The mode also names the suite and its log, so if you use one twice, change `run`
to take a separate name.

For a different test program:

1. Add it to `$builds` in `gwim-it.ps1`, with `os = 'linux'`.
2. In `run-linux.sh`, `fetch` it and `chmod +x` it, as is done for
   `krb5multileg.test`.
3. Run it the way the `run` function does. Keep the check for skips and the
   upload to `results/`, and set `failed=1` if it fails.

If it needs another Ubuntu package, add that to `cloud-init.yaml` and rebuild
the lab.

### Add a server or a server mode

Add a line to `$servers` in `scripts/configure-web.ps1`:

```powershell
@{ port = 8446; run = "$secure -server-addr :8446 -channel-binding required -your-new-flag" }
```

`$secure` holds the certificate and LDAP options for `min-win-server`. A new
port needs a new lab, because of the firewall rule.

For a new server program, make three more changes:

- add it to `$builds` in `gwim-it.ps1`;
- download it with `Get-Blob` in `configure-web.ps1`;
- add its process name to both `Get-Process` calls there, or its file will be
  locked on the next `test`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `QuotaExceeded`, or the size is not offered | The region or VM family has too little quota. Request more under **Quotas > Compute** in the portal, or pass another `-VmSize` or `-Location` |
| `already exists; run 'down' first` | An earlier lab, possibly half built. Run `down` |
| `no lab named ... was started from here` | The state file is missing. Use the folder and `-Name` you ran `up` with, or run `down` and `up` again |
| A suite reports `skipped=1` or more | Usually no Kerberos ticket. The log gives the reason |
| A suite reports `exit=timeout` | It ran for more than 5 minutes |
| `up` failed partway, or was interrupted | The lab still costs money. Run `down`: it also stops a deployment that is still running. See [Interrupted runs](#interrupted-runs) |
| `... is already being deleted; waiting` | An earlier teardown was interrupted after it asked Azure to delete the group. `down` waits for that deletion to finish |
| `browser-edge`: `TestServerIsInLocalIntranetZone` fails | The zone mapping did not apply for alice. Check `ZoneMap\Domains\gwim.test` under the policy key on `brw01`, and that the machine's `ZoneMap` value `IEHarden` is 0. Do not check the zone from Run Command: as `SYSTEM` every site is in the Internet zone |
| `browser-edge`: `TestWindowsLetsEdgeSendCredentials` fails | The log names the setting that is not in effect for alice. `credentialsPolicy` other than `131072` (`0x20000`) means the zone's logon policy is not the lab's |
| `browser-edge`: `Edge sent no credentials` | The server got no token. If the two policy tests passed, Edge did not try: check `results/<name>/results/web01/server-8446.log` |
| `browser-edge`: `the server rejected the channel binding` | Edge's binding did not match the server's certificate. The server's reason is in the message |
| `browser-edge`: `Edge fell back to NTLM`, or domain `corp` | Usually no ticket for `HTTP/web01.corp.gwim.test`. The `klist` lines at the end of the log list alice's tickets. Check the SPN on `svc-gwim`, and DNS on `brw01` |
| `browser-edge`: `TestReplayedTokenIsRefused` fails with `accepted a replayed Kerberos token` | A real finding: the server accepted the same login twice. Do not loosen the test |
| `browser-edge-ntlm`: `the Kerberos-only server accepted Edge's login` | Edge did not put the port in the SPN, so it got its usual ticket. The test checks that the policy is set; if it is, Edge no longer honours it |
| `browser-edge-ntlm`: `Windows got a ticket for HTTP/...:8446` | Some account has the SPN with the port, so Windows did not need to fall back |
| `browser-edge`: `ERR_CERT_AUTHORITY_INVALID` | `brw01` does not trust the lab's root; `join.ps1` installs it. Rebuild the lab |
| `run-browser.ps1` fails downloading Node.js or running `npm ci` | `brw01` reaches nodejs.org and the npm registry through the NAT gateway. Run `test` again; a checksum mismatch means the download was not the pinned file |
| `dc01: WARNING: ... No static IP addresses were found on this computer`, while the forest is created | Expected, and harmless. Each VM's address is fixed on its Azure network interface (in `infra/lab.bicep`), and Azure's DHCP always hands out that address; Windows checks only its own adapter settings, so it cannot tell. Do not set a static address inside Windows: on an Azure VM that can cut it off from the network, and with it Run Command |

**Logs.** Test logs are in `results/<name>/results/`, and the server logs, named
by port, in `results/<name>/results/web01/`: `server-8446.log` is the server
the browser suite uses. To read one on `web01` while the lab is up:

```powershell
az vm run-command invoke -g gwim-it-dev -n web01 --command-id RunPowerShellScript `
    --scripts "Get-Content C:\gwim\logs\server-8443.log -Tail 50" --query "value[0].message" -o tsv
```
