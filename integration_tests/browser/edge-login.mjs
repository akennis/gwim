// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Logs in to a gwim server with headless Edge, as the Windows user running
// this script, and checks that the server authenticated that user with
// Kerberos, from a fresh ticket, and refuses what should not pass. Run by
// scripts/run-browser.ps1 in the Azure lab, on a domain member that has the
// server's domain in its Local intranet zone, against a testserver started
// with -use-ntlm=false -channel-binding required -echo-token.
//
// Output follows "go test -v", so the lab judges it like the Go suites: it
// passes only with exit code 0, at least one "--- PASS" and no "--- SKIP".
//
//   node --use-system-ca edge-login.mjs --server-url https://web01.corp.gwim.test:8446/ \
//     --edge "C:\...\msedge.exe" --user alice --realm corp.gwim.test [--mode ntlm-fallback]
//
// --mode ntlm-fallback runs only the test that makes Edge fall back to NTLM.
// It needs Edge's EnableAuthNegotiatePort policy, which run-browser.ps1 sets
// for that suite alone.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { chromium } from 'playwright-core';

const { values: opt } = parseArgs({
  options: {
    'server-url': { type: 'string' },
    edge: { type: 'string' },
    user: { type: 'string' },
    realm: { type: 'string' },
    mode: { type: 'string', default: 'kerberos' },
  },
});
if (!['kerberos', 'ntlm-fallback'].includes(opt.mode)) {
  console.log(`--mode must be kerberos or ntlm-fallback, not ${opt.mode}`);
  process.exit(2);
}
const fallback = opt.mode === 'ntlm-fallback';
for (const name of ['server-url', 'edge', 'user', 'realm']) {
  if (!opt[name]) {
    console.log(`--${name} is required`);
    process.exit(2);
  }
}
const serverURL = new URL(opt['server-url']);
const whoamiURL = new URL('whoami', serverURL).href;
const spn = `HTTP/${serverURL.hostname}`;
const user = opt.user.toLowerCase();
const realm = opt.realm.toLowerCase();
// How klist names the user: alice @ CORP.GWIM.TEST.
const klistPrincipal = `${user} @ ${realm.toUpperCase()}`;
// The key Group Policy's site-to-zone list uses: the last two labels.
const registrable = realm.split('.').slice(-2).join('.');
const system32 = `${process.env.SystemRoot}\\System32`;
const here = dirname(fileURLToPath(import.meta.url));

let failed = false;

// Runs one test and prints it the way "go test -v" does.
async function test(name, fn, { mode = 'kerberos' } = {}) {
  if (mode !== opt.mode) return;
  console.log(`=== RUN   ${name}`);
  // Indented like t.Log, every line, without Playwright's terminal colours.
  const log = (text) => {
    for (const line of String(text).replace(/\x1b\[[0-9;]*m/g, '').split(/\r?\n/)) {
      if (line.trim()) console.log(`    ${line}`);
    }
  };
  const start = performance.now();
  let ok = true;
  try {
    await fn(log);
  } catch (err) {
    ok = false;
    log(err?.detail ? err.message : String(err?.stack ?? err));
  }
  const seconds = ((performance.now() - start) / 1000).toFixed(2);
  console.log(`--- ${ok ? 'PASS' : 'FAIL'}: ${name} (${seconds}s)`);
  if (!ok) failed = true;
}

// A failure whose message says it all, printed without a stack.
function fail(message) {
  const err = new Error(message);
  err.detail = true;
  throw err;
}

function expectEqual(what, got, want) {
  if (got !== want) fail(`${what} is ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}

// What Windows decides about sending this user's credentials to the server,
// and the settings behind it, asked as this user. See auth-policy.ps1.
function authPolicy() {
  const out = execFileSync(`${system32}\\WindowsPowerShell\\v1.0\\powershell.exe`, [
    '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-File', join(here, 'auth-policy.ps1'), '-Url', serverURL.href, '-Domain', registrable,
  ], { encoding: 'utf8' });
  return JSON.parse(out);
}

// The Kerberos tickets of this logon session, which Edge shares.
function tickets() {
  const out = execFileSync(`${system32}\\klist.exe`, ['tickets'], { encoding: 'utf8' });
  return out.split(/^#\d+>/m).slice(1).map((entry) => ({
    client: entry.match(/Client:\s*(.+?)\s*$/m)?.[1] ?? '',
    server: entry.match(/Server:\s*(.+?)\s*$/m)?.[1] ?? '',
  }));
}

function serviceTickets() {
  const want = spn.toLowerCase();
  return tickets().filter((t) => t.server.toLowerCase().startsWith(`${want} @`));
}

// Why the server refused a request, from the page testserver sends with every
// refusal: the reason, then "[token: <mechanism of the token it received>]".
function diagnose(status, body) {
  const page = body.replace(/\s+/g, ' ').trim().slice(0, 400);
  let what = `the server refused the login (${status})`;
  if (/\[token: none\]/.test(body)) {
    what = 'Edge sent no credentials: Windows did not let it, or it never tried (see TestWindowsLetsEdgeSendCredentials)';
  } else if (/channel bindings?/i.test(body)) {
    what = 'the server rejected the channel binding';
  } else if (/\[token: NTLM\]/.test(body)) {
    what = 'Edge fell back to NTLM';
  }
  return `${what}. Server: ${page}`;
}

let edgeVersionLogged = false;

// Opens url in a fresh headless Edge and returns the status and body. Edge
// verifies the server's certificate against the machine's trusted roots, as
// by default.
async function edgeGet(log, url, args = []) {
  // A persistent profile, as a user's Edge has: by default Edge sends no
  // Windows credentials from an InPrivate profile, which is what Playwright's
  // other contexts are.
  const profile = mkdtempSync(join(tmpdir(), 'gwim-edge-'));
  const context = await chromium.launchPersistentContext(profile, {
    executablePath: opt.edge,
    headless: true,
    ignoreHTTPSErrors: false,
    args,
  });
  try {
    if (!edgeVersionLogged) {
      log(`Edge ${context.browser()?.version() ?? '(version unknown)'}`);
      edgeVersionLogged = true;
    }
    const page = context.pages()[0] ?? await context.newPage();
    // Edge answers a 401 inside its network stack, so the challenges do not
    // show here; the page testserver sends with a refusal says why.
    let response;
    try {
      response = await page.goto(url, { timeout: 60_000 });
    } catch (err) {
      const message = String(err.message).split('\n')[0];
      if (/ERR_CERT_|ERR_SSL_/.test(message)) fail(`Edge rejected the server's certificate: ${message}`);
      fail(`Edge could not load ${url}: ${message}`);
    }
    if (!response) fail(`no response from ${url}`);
    return { status: response.status(), body: await response.text() };
  } finally {
    await context.close();
    rmSync(profile, { recursive: true, force: true });
  }
}

// The token Edge logged in with, which /whoami returns for the replay test.
let edgeToken;

// Edge has no allow-list of servers (the AuthServerAllowlist policy), so it
// sends Windows credentials without asking only to a site that Windows puts
// in the Local intranet zone.
await test('TestServerIsInLocalIntranetZone', async (log) => {
  const policy = authPolicy();
  log(`asked as ${policy.user}: ${serverURL.href} is in zone ${policy.zone}`);
  expectEqual('the zone (1 is Local intranet)', policy.zone, 1);
});

// The rest of what Edge's decision rests on, as this user sees it: the
// zone's logon policy as Windows applies it to this URL, and each setting the
// lab makes. A stale allow-list or a leftover setting fails here rather than
// passing by accident.
await test('TestWindowsLetsEdgeSendCredentials', async (log) => {
  const p = authPolicy();
  log(JSON.stringify(p));
  expectEqual('URLACTION_CREDENTIALS_USE for the URL (0x20000: automatic logon only in the Intranet zone)', p.credentialsPolicy, 0x20000);
  expectEqual('whether Edge may send credentials without asking', p.edgeSendsCredentials, true);
  expectEqual(`the site-to-zone policy for ${registrable}`, p.zoneMapPolicy, 1);
  expectEqual('the Intranet zone logon policy', p.intranetLogonPolicy, 0x20000);
  expectEqual('IEHarden for the machine', p.ieHardenMachine, 0);
  if (p.ieHardenUser === 1) fail('IE Enhanced Security Configuration is on for this user');
  expectEqual("Edge's AuthServerAllowlist policy", p.authServerAllowlist, '');
  if (p.authSchemes && !/negotiate/i.test(p.authSchemes)) fail(`Edge's AuthSchemes policy leaves out Negotiate: ${p.authSchemes}`);
  if (p.enableAuthNegotiatePort) fail("Edge's EnableAuthNegotiatePort policy is set, left over from the NTLM fallback suite");
});

// The login itself. The tickets are purged first, so the service ticket the
// server accepts must be one this logon gets now, for this user. The server
// requires channel binding, so a pass also shows that Edge bound its login to
// the TLS connection. A 200 alone would not prove Kerberos: the server reports
// the mechanism of the token it received, and the domain, which is the realm
// for Kerberos and the NetBIOS name for NTLM.
await test('TestEdgeLogsInWithKerberos', async (log) => {
  execFileSync(`${system32}\\klist.exe`, ['purge'], { encoding: 'utf8' });
  if (serviceTickets().length > 0) fail(`klist purge left a ticket for ${spn}`);
  log(`purged this logon's tickets; none for ${spn}`);

  const { status, body } = await edgeGet(log, whoamiURL);
  if (status !== 200) fail(diagnose(status, body));
  let who;
  try {
    who = JSON.parse(body);
  } catch {
    fail(`${whoamiURL} did not answer JSON: ${body.slice(0, 300)}`);
  }
  const { token, ...shown } = who;
  log(`server says: ${JSON.stringify(shown)}`);
  edgeToken = token;

  expectEqual('the mechanism of the token the server received', who.mechanism, 'Kerberos');
  expectEqual('the server mode', who.serverMode, 'Kerberos');
  expectEqual('the user', who.user, user);
  expectEqual('the domain', who.domain, realm);

  const fresh = serviceTickets();
  if (fresh.length === 0) fail(`after the login this logon holds no ticket for ${spn}`);
  for (const t of fresh) {
    log(`ticket: ${t.client} -> ${t.server}`);
    expectEqual(`the client of the ticket for ${spn}`, t.client.toLowerCase(), klistPrincipal.toLowerCase());
  }
});

// The token Edge just logged in with, sent again on a new connection. The
// server must refuse it: whoever captures a login must not be able to repeat
// it. It is the same server, certificate and channel binding, so only the
// replay itself can stop it.
await test('TestReplayedTokenIsRefused', async (log) => {
  if (!edgeToken) fail('no token to replay: the server was not started with -echo-token, or the login failed');
  let response;
  try {
    response = await fetch(whoamiURL, { headers: { Authorization: `Negotiate ${edgeToken}` } });
  } catch (err) {
    fail(`cannot reach ${whoamiURL} from Node.js: ${err.cause?.message ?? err.message}. Is node run with --use-system-ca?`);
  }
  const body = await response.text();
  log(`replay answered ${response.status}: ${body.replace(/\s+/g, ' ').trim().slice(0, 300)}`);
  if (response.ok) fail('the server accepted a replayed Kerberos token');
  // Refused as a replay of a Kerberos token, not because it was garbled.
  if (!/\[token: Kerberos\]/.test(body)) fail('the server did not read the replayed token as Kerberos');
});

// The false green this suite exists to catch, made to happen. Edge's
// EnableAuthNegotiatePort policy puts the port in the SPN, and no account has
// HTTP/web01.corp.gwim.test:8446, so Windows gets no ticket and Negotiate falls
// back to NTLM. (Edge ignores the old command-line switch for this.) Windows
// Server 2022 sends a raw NTLM message, which gwim refuses at once; NTLM
// wrapped in SPNEGO would be refused when its handshake finishes, for its
// package, so HTTP/1.1, where that handshake can finish. Either way the
// server must refuse, and say it received NTLM.
await test('TestEdgeFallbackToNTLMIsRefused', async (log) => {
  const p = authPolicy();
  expectEqual("Edge's EnableAuthNegotiatePort policy, which this test needs", p.enableAuthNegotiatePort, 1);
  const { status, body } = await edgeGet(log, whoamiURL, ['--disable-http2']);
  log(`answered ${status}: ${body.replace(/\s+/g, ' ').trim().slice(0, 300)}`);
  if (status === 200) fail(`the Kerberos-only server accepted Edge's login, which should have been NTLM: ${body.slice(0, 300)}`);
  if (!/\[token: NTLM\]/.test(body)) fail(`expected the server to report an NTLM token: ${diagnose(status, body)}`);
  if (!/raw NTLM token|authenticated with NTLM/.test(body)) fail(`expected the server to refuse NTLM as NTLM: ${diagnose(status, body)}`);
  log(/raw NTLM token/.test(body)
    ? 'refused at the first token: Edge sent raw NTLM'
    : 'refused when the NTLM handshake finished, for its package');
  const withPort = tickets().filter((t) => t.server.toLowerCase().startsWith(`${spn.toLowerCase()}:`));
  if (withPort.length > 0) fail(`Windows got a ticket for ${withPort[0].server}, so it had no need to fall back`);
}, { mode: 'ntlm-fallback' });

// The whole ticket cache, for the log.
try {
  const listing = execFileSync(`${system32}\\klist.exe`, ['tickets'], { encoding: 'utf8' });
  console.log(`klist: ${serviceTickets().length > 0 ? 'holds a' : 'holds no'} ticket for ${spn}`);
  console.log(listing.trim().split(/\r?\n/).map((l) => `  ${l}`).join('\n'));
} catch (err) {
  console.log(`klist failed: ${err.message}`);
}

console.log(failed ? 'FAIL' : 'PASS');
process.exit(failed ? 1 : 0);
