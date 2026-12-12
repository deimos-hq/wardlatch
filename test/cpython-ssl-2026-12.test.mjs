// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// cpython-ssl-2026-12 (12 Dec 2026): Python's ssl module asked how it behaves, not which version it reports. Every
// verdict is driven here from outputs no installed Python gives (a failed control, a half answer, garbage), and the run
// path from fake programs, so a probe that cannot tell fixed from vulnerable is UNKNOWN, never SAFE.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, realpathSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verdict, checkPySsl, PROBE } from '../lib/pyssl.mjs';
import { spawnSync } from 'node:child_process';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'cpython-ssl-2026-12.json'), 'utf8'));
const line = (o) => 'noise before\nWARDLATCH-PYSSL ' + JSON.stringify({ version: '3.12.0', ssl: 'OpenSSL 3.0.0', defaultChecks: true, control: true, noHostAccepted: false, getServerCertChecksHost: true, ...o }) + '\n';
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-pyssl-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));

test('PS1 both flaws present: EXPOSED, naming both CVEs, with the fix', () => {
  const r = verdict('/x/python3', line({ noHostAccepted: true, getServerCertChecksHost: false }), INC);
  assert.equal(r.status, 'EXPOSED');
  assert.deepEqual(r.cves, ['CVE-2026-19553', 'CVE-2026-19552']);
  assert.equal(r.fix, INC.fix);
});

test('PS2 each flaw alone is EXPOSED with only its CVE; neither is SAFE', () => {
  assert.deepEqual(verdict('/x', line({ noHostAccepted: true }), INC).cves, ['CVE-2026-19553']);
  assert.deepEqual(verdict('/x', line({ getServerCertChecksHost: false }), INC).cves, ['CVE-2026-19552']);
  assert.equal(verdict(dir, line({}), INC).status, 'SAFE', 'a SAFE needs a receipt that exists');
  assert.equal(verdict('/no/such/python3', line({}), INC).status, 'UNKNOWN', 'and a receipt that does not hold is never SAFE');
});

test('PS3 a failed control is UNKNOWN even when the rest reads as fixed', () => {
  const r = verdict('/x', line({ control: false, controlError: 'SSLError()' }), INC);
  assert.equal(r.status, 'UNKNOWN');
  assert.match(r.reason, /control failed/);
});

test('PS4 a half answer, garbage, or no marker line is UNKNOWN, never SAFE', () => {
  assert.equal(verdict('/x', line({ noHostAccepted: null, noHostError: 'TypeError' }), INC).status, 'UNKNOWN');
  assert.equal(verdict('/x', line({ getServerCertChecksHost: null, gscError: 'AttributeError' }), INC).status, 'UNKNOWN');
  assert.equal(verdict('/x', 'WARDLATCH-PYSSL {not json', INC).status, 'UNKNOWN');
  assert.equal(verdict('/x', '', INC).status, 'UNKNOWN');
  assert.equal(verdict('/x', JSON.stringify({ control: true, noHostAccepted: false, getServerCertChecksHost: true }), INC).status, 'UNKNOWN', 'no marker');
});

test('PS5 the run path: a fake python is run and judged; one that fails to run is UNKNOWN; a copy not run gets its own row', async () => {
  const fake = (name, body) => { const p = join(dir, name); writeFileSync(p, `#!/bin/sh\n${body}\n`); chmodSync(p, 0o755); return p; };
  const bad = fake('py-bad', `printf '%s' '${line({ noHostAccepted: true }).replace(/'/g, "'\\''")}'`);
  const good = fake('py-good', `printf '%s' '${line({}).replace(/'/g, "'\\''")}'`);
  const dead = fake('py-dead', 'exit 3');
  const rows = await checkPySsl(INC, { ask: () => ({ run: [bad, good, dead], notRun: [join(dir, 'py-skipped')] }) });
  assert.deepEqual(rows.map((r) => r.status), ['EXPOSED', 'SAFE', 'UNKNOWN', 'UNKNOWN']);
  assert.match(rows[3].reason, /^not run: /);
  assert.match(rows[3].reason, /ValueError/, 'says how to check it by hand');
});

test('PS6 no Python at all says so', async () => {
  const rows = await checkPySsl(INC, { ask: () => ({ run: [], notRun: [] }) });
  assert.equal(rows.length, 1);
  assert.match(rows[0].reason, /no python3 found/);
});

const REAL = ['/usr/bin/python3', '/opt/homebrew/bin/python3', '/usr/local/bin/python3'].find((p) => spawnSync(p, ['-I', '-S', '-c', 'pass']).status === 0);
test('PS7 a real Python answers the probe and passes its control (never UNKNOWN on a working copy)', { skip: !REAL && 'no python3 here' }, () => {
  const r = spawnSync(REAL, ['-I', '-S', '-c', PROBE], { encoding: 'utf8' });
  const v = verdict(REAL, r.stdout, INC);
  assert.ok(['EXPOSED', 'SAFE'].includes(v.status), `${REAL}: ${v.status} ${v.reason}`);
});
