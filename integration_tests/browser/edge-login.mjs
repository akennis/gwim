// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Logs in to a gwim server with headless Edge, as the Windows user running
// this script, and checks that the server authenticated that user with
// Kerberos. Run by scripts/run-browser.ps1 in the Azure lab, on a domain
// member that has the server's domain in its Local intranet zone.
//
// Output follows "go test -v", so the lab judges it like the Go suites: it
// passes only with exit code 0, at least one "--- PASS" and no "--- SKIP".
//
//   node edge-login.mjs --server-url https://web01.corp.gwim.test:8446/ \
//     --edge "C:\...\msedge.exe" --user alice --realm corp.gwim.test

import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { chromium } from 'playwright-core';

const { values: opt } = parseArgs({
  options: {
    'server-url': { type: 'string' },
    edge: { type: 'string' },
    user: { type: 'string' },
    realm: { type: 'string' },
  },
});
for (const name of ['server-url', 'edge', 'user', 'realm']) {
  if (!opt[name]) {
    console.log(`--${name} is required`);
    process.exit(2);
  }
}
const serverURL = new URL(opt['server-url']);
const spn = `HTTP/${serverURL.hostname}`;
const system32 = `${process.env.SystemRoot}\\System32`;

let failed = false;

// Runs one test and prints it the way "go test -v" does.
async function test(name, fn) {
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
    log(String(err?.stack ?? err));
  }
  const seconds = ((performance.now() - start) / 1000).toFixed(2);
  console.log(`--- ${ok ? 'PASS' : 'FAIL'}: ${name} (${seconds}s)`);
  if (!ok) failed = true;
}

function expectEqual(what, got, want) {
  if (got !== want) throw new Error(`${what} is ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}

// Edge has no allow-list of servers (the AuthServerAllowlist policy), so it
// sends Windows credentials without asking only to a site that Windows puts
// in the Local intranet zone. This asks Windows, as the user Edge runs as.
await test('TestServerIsInLocalIntranetZone', async (log) => {
  const zone = execFileSync(`${system32}\\WindowsPowerShell\\v1.0\\powershell.exe`, [
    '-NoProfile', '-NonInteractive', '-Command',
    `[System.Security.Policy.Zone]::CreateFromUrl('${serverURL.href}').SecurityZone`,
  ], { encoding: 'utf8' }).trim();
  log(`${serverURL.href} is in the ${zone} zone`);
  expectEqual('the zone', zone, 'Intranet');
});

// The server requires channel binding, so a pass also shows that Edge bound
// its login to the TLS connection.
await test('TestEdgeLogsInWithKerberos', async (log) => {
  // A persistent profile, as a user's Edge has: by default Edge sends no
  // Windows credentials from an InPrivate profile, which is what Playwright's
  // other contexts are. Edge verifies the server's certificate against the
  // machine's trusted roots, as by default.
  const profile = mkdtempSync(join(tmpdir(), 'gwim-edge-'));
  const context = await chromium.launchPersistentContext(profile, {
    executablePath: opt.edge,
    headless: true,
    ignoreHTTPSErrors: false,
  });
  try {
    log(`Edge ${context.browser()?.version() ?? '(version unknown)'}`);
    const page = context.pages()[0] ?? await context.newPage();

    // Edge answers the 401 itself, inside its network stack, so the challenge
    // may not show here. What does show is logged for a failure's sake.
    page.on('response', async (response) => {
      const auth = response.headers()['www-authenticate'];
      const scheme = auth ? auth.split(' ')[0] : 'none';
      log(`${response.status()} ${response.url()} (WWW-Authenticate: ${scheme})`);
    });

    const url = new URL('whoami', serverURL).href;
    const response = await page.goto(url, { timeout: 60_000 });
    if (!response) throw new Error(`no response from ${url}`);
    const body = await response.text();
    if (response.status() !== 200) {
      throw new Error(`${url} answered ${response.status()}: ${body.slice(0, 300)}\n` +
        'A 401 usually means Edge sent no credentials: check the Local intranet zone setup');
    }
    let who;
    try {
      who = JSON.parse(body);
    } catch {
      throw new Error(`${url} did not answer JSON: ${body.slice(0, 300)}`);
    }
    log(`server says: ${JSON.stringify(who)}`);

    // The server's own reading of the token it received. NTLM inside SPNEGO
    // would read "NTLM" here even though Negotiate was the scheme.
    expectEqual('the mechanism the server received', who.mechanism, 'Kerberos');
    expectEqual('the server mode', who.serverMode, 'Kerberos');
    expectEqual('the user', who.user, opt.user.toLowerCase());
    // A Kerberos login names the realm; an NTLM one the NetBIOS domain.
    expectEqual('the domain', who.domain, opt.realm.toLowerCase());
  } finally {
    await context.close();
    rmSync(profile, { recursive: true, force: true });
  }
});

// Evidence from the client's side, for the log only: the service ticket Edge
// asked for. The test's verdict rests on what the server saw.
try {
  const tickets = execFileSync(`${system32}\\klist.exe`, ['tickets'], { encoding: 'utf8' });
  const has = tickets.toLowerCase().includes(spn.toLowerCase());
  console.log(`klist: ${has ? 'holds a' : 'holds no'} ticket for ${spn}`);
  console.log(tickets.trim().split(/\r?\n/).map((l) => `  ${l}`).join('\n'));
} catch (err) {
  console.log(`klist failed: ${err.message}`);
}

console.log(failed ? 'FAIL' : 'PASS');
process.exit(failed ? 1 : 0);
