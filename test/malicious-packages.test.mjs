// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Phase 3: OSV's malicious-package records (source osv-malicious) and the generated incident malicious-packages.
// A name OSV lists is never SAFE: a listed release, or any release of a package listed in every release, is EXPOSED;
// another release of that name is REVIEW.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, realpathSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { judgePinned } from '../lib/lockfiles.mjs';
import { maliciousOf } from '../scripts/coverage/malicious.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const PRELOAD = ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs')];
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'malicious-packages.json'), 'utf8'));
const SNAP = JSON.parse(readFileSync(join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json'), 'utf8'));
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-mal-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));

const rule = (versions) => ({ name: 'evil-pkg', malicious: true, source: 'OSV MAL-2026-1', versions });

test('MP1 judging: every-release and listed releases EXPOSED (any spelling of version), another release or none REVIEW, never SAFE', () => {
  assert.equal(judgePinned('9.9.9', rule(null)).status, 'EXPOSED');
  assert.equal(judgePinned('0.0.0-canary.1', rule(null)).status, 'EXPOSED');
  assert.equal(judgePinned('', rule(null)).status, 'EXPOSED');
  assert.equal(judgePinned('1.1.4', rule(['1.1.2', '1.1.4'])).status, 'EXPOSED');
  assert.equal(judgePinned('1.0.0-rc.1', rule(['1.0.0-rc.1'])).status, 'EXPOSED');
  for (const v of ['2.0.0', '', '1.1.4-beta']) {
    const r = judgePinned(v, rule(['1.1.2', '1.1.4']));
    assert.equal(r.status, 'REVIEW', v);
    assert.match(r.reason, /MAL-2026-1/);
  }
});

test('MP2 reading a record: an open range from the first release wins over a list; withdrawn, older or non-MAL records are left out', () => {
  const since = '2026-06-09';
  const rec = (o) => ({ id: 'MAL-2026-9', published: '2026-07-01T00:00:00Z', affected: [{ package: { ecosystem: 'npm', name: 'x' }, ...o }], ...(o.top ?? {}) });
  assert.equal(maliciousOf(rec({ versions: ['1.0.0'], ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }), { since }).packages[0].versions, null);
  assert.deepEqual(maliciousOf(rec({ versions: ['1.0.1', '1.0.0'] }), { since }).packages[0].versions, ['1.0.0', '1.0.1']);
  assert.equal(maliciousOf(rec({ ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }, { type: 'SEMVER', events: [{ introduced: '1.0.0' }, { last_affected: '1.0.3' }] }] }), { since }).packages[0].versions, null);
  const ended = maliciousOf(rec({ ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.0.3' }] }] }), { since }).packages[0];
  assert.ok(ended.ranges && ended.versions.length === 0, 'a range with an end is kept, never widened');
  assert.equal(maliciousOf({ ...rec({ versions: ['1'] }), withdrawn: '2026-08-01T00:00:00Z' }, { since }), null);
  assert.equal(maliciousOf({ ...rec({ versions: ['1'] }), published: '2026-06-08T23:00:00Z' }, { since }), null);
  assert.equal(maliciousOf({ ...rec({ versions: ['1'] }), id: 'GHSA-xxxx-xxxx-xxxx' }, { since }), null);
});

test('MP3 the incident names every MAL- record in the snapshot, under the name and versions the snapshot gives', () => {
  const text = readFileSync(join(ROOT, 'lib', 'incidents', 'malicious-packages.json'), 'utf8');
  assert.ok(SNAP.malicious.length > 1000);
  // per ecosystem: one name can be malicious on npm and on PyPI under different records (boardflow)
  const key = (eco, n) => (eco === 'PyPI' ? n.toLowerCase().replace(/[-_.]+/g, '-') : n);
  const byName = new Map([...INC.lockfiles.packages.map((p) => [key('npm', p.name), p]), ...INC.pyLockfiles.packages.map((p) => [`py:${key('PyPI', p.name)}`, p])]);
  for (const m of SNAP.malicious) {
    assert.ok(text.includes(`"${m.id}"`), m.id);
    for (const p of m.packages) {
      const r = byName.get(m.ecosystem === 'PyPI' ? `py:${key('PyPI', p.name)}` : p.name);
      assert.ok(r && r.mal.includes(m.id), `${m.id} ${p.name}`);
      if (p.versions === null || p.ranges) assert.equal(r.versions, undefined, `${p.name}: every release`);
      else if (r.versions) for (const v of p.versions) assert.ok(r.versions.includes(v), `${p.name} ${v}`);
    }
  }
});

test('MP4 the command: npm and Python lockfiles, each row as judged; a clean project is SAFE with its receipt', () => {
  const whole = INC.lockfiles.packages.find((p) => !p.versions);
  const listed = INC.lockfiles.packages.find((p) => p.versions?.some((v) => /^\d+\.\d+\.\d+$/.test(v)));
  const py = INC.pyLockfiles.packages.find((p) => p.versions?.some((v) => /^\d+\.\d+\.\d+$/.test(v)));
  const lv = listed.versions.find((v) => /^\d+\.\d+\.\d+$/.test(v)), pv = py.versions.find((v) => /^\d+\.\d+\.\d+$/.test(v));
  const proj = join(dir, 'p'), clean = join(dir, 'clean'), home = join(dir, 'home');
  for (const d of ['a', 'b', 'c']) mkdirSync(join(proj, d), { recursive: true });
  mkdirSync(join(clean, 'k'), { recursive: true }); mkdirSync(home, { recursive: true });
  const lock = (pins) => JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': { name: 'x' }, ...Object.fromEntries(pins.map(([n, v]) => [`node_modules/${n}`, { version: v }])) } });
  writeFileSync(join(proj, 'a', 'package-lock.json'), lock([[whole.name, '9.9.9'], [listed.name, lv], ['left-pad', '1.3.0']]));
  writeFileSync(join(proj, 'b', 'package-lock.json'), lock([[listed.name, '99.0.0']]));
  writeFileSync(join(proj, 'c', 'uv.lock'), `version = 1\n\n[[package]]\nname = "${py.name}"\nversion = "${pv}"\nsource = { registry = "https://pypi.org/simple" }\n`);
  writeFileSync(join(clean, 'k', 'package-lock.json'), lock([['left-pad', '1.3.0']]));
  const { NODE_OPTIONS, ...rest } = process.env;
  const scan = (p) => {
    const r = spawnSync(process.execPath, [...PRELOAD, BIN, '--incident', 'malicious-packages', '--paths', p, '--no-containers', '--json'], { encoding: 'utf8', env: { ...rest, WARDLATCH_TEST_OWN_DIR: dir, HOME: home, PATH: home }, maxBuffer: 64 * 1024 * 1024 });
    return { code: r.status, rows: JSON.parse(r.stdout).results.filter((x) => x.incident === 'malicious-packages') };
  };
  const got = scan(proj);
  const row = (name, file) => got.rows.find((x) => x.name?.toLowerCase() === name.toLowerCase() && x.file.endsWith(file));
  assert.equal(row(whole.name, join('a', 'package-lock.json'))?.status, 'EXPOSED');
  assert.equal(row(listed.name, join('a', 'package-lock.json'))?.status, 'EXPOSED');
  assert.equal(row(listed.name, join('b', 'package-lock.json'))?.status, 'REVIEW');
  assert.equal(row(py.name, 'uv.lock')?.status, 'EXPOSED', JSON.stringify(got.rows.map((x) => [x.name, x.status])));
  assert.ok(!got.rows.some((x) => x.name === 'left-pad'));
  assert.equal(got.code, 1);
  const ok = scan(clean);
  assert.deepEqual(ok.rows.map((x) => x.status), ['SAFE']);
  assert.equal(ok.code, 0);
});

test('MP5 the daily sweep files one issue for every malicious-record gap, never one each; any other gap keeps its own', async () => {
  const { plan } = await import('../scripts/coverage/gap-issues.mjs');
  const gaps = Array.from({ length: 150 }, (_, i) => ({ key: `MAL-2026-${i}`, source: 'osv-malicious', component: `npm x${i}`, classes: ['malicious'] }));
  gaps.push({ key: 'CVE-2026-1', source: 'cisa-kev', component: 'A B', impact: 'x', classes: ['exploited'] });
  const p = plan({ complete: true, gaps, read: 'r', since: 's' }, []);
  assert.equal(p.length, 2);
  assert.match(p[0].title, /osv-malicious \(150 records/);
  assert.match(p[0].body, /and 50 more/);
  assert.match(p[1].title, /CVE-2026-1/);
});
