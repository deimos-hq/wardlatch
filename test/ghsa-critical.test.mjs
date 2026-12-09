// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Phase 3: GitHub's npm and PyPI advisories rated critical or in CISA's catalog (source osv-ghsa) and the generated
// incident ghsa-critical. A pin inside an affected range is EXPOSED; a range read wrong is a false SAFE, so the range
// reading and the bound conversion are tested first.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, realpathSync, readFileSync, writeFileSync, readdirSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { judgePinned } from '../lib/lockfiles.mjs';
import { rangesOf, ghsaOf } from '../scripts/coverage/ghsa.mjs';
import { plainBound, plainRange } from '../scripts/coverage/ghsa-incident.mjs';
import { check, namedCves, SNAPSHOT, DECLINED, INCIDENTS } from '../scripts/coverage/check.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const PRELOAD = ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs')];
const INC_FILE = join(ROOT, 'lib', 'incidents', 'ghsa-critical.json');
const INC = JSON.parse(readFileSync(INC_FILE, 'utf8'));
const SNAP = JSON.parse(readFileSync(SNAPSHOT, 'utf8'));
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-ghsa-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));

test('G1 reading OSV ranges: each introduced ends at the fixed or last_affected after it; an open one stays open; a GIT range is refused', () => {
  assert.deepEqual(rangesOf([{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { fixed: '2.0.5' }] }], 'x'),
    [{ introduced: '0', fixed: '1.2.0' }, { introduced: '2.0.0', fixed: '2.0.5' }]);
  assert.deepEqual(rangesOf([{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { last_affected: '1.4' }] }, { type: 'ECOSYSTEM', events: [{ introduced: '3.0' }] }], 'x'),
    [{ introduced: '1.0', lastAffected: '1.4' }, { introduced: '3.0' }]);
  assert.throws(() => rangesOf([{ type: 'GIT', events: [{ introduced: 'abc' }] }], 'x'), /GIT range/);
  assert.throws(() => rangesOf([{ type: 'SEMVER', events: [{ fixed: '1.0.0' }] }], 'x'), /no start/);
});

test('G2 in scope: critical, or a CVE in CISA\'s catalog; not withdrawn, not older, not high; a package with no range is every release', () => {
  const since = '2026-06-09', kev = new Set(['CVE-2026-1001']);
  const rec = (o) => ({ id: 'GHSA-aaaa-bbbb-cccc', published: '2026-07-01T00:00:00Z', aliases: ['CVE-2026-1002'], database_specific: { severity: 'CRITICAL' }, affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.0' }] }] }], ...o });
  assert.ok(ghsaOf(rec({}), { since, kev, ecosystem: 'npm' }));
  assert.equal(ghsaOf(rec({ database_specific: { severity: 'HIGH' } }), { since, kev, ecosystem: 'npm' }), null);
  assert.equal(ghsaOf(rec({ database_specific: { severity: 'HIGH' }, aliases: ['CVE-2026-1001'] }), { since, kev, ecosystem: 'npm' }).kev, true);
  assert.equal(ghsaOf(rec({ withdrawn: '2026-08-01T00:00:00Z' }), { since, kev, ecosystem: 'npm' }), null);
  assert.equal(ghsaOf(rec({ published: '2026-06-08T00:00:00Z' }), { since, kev, ecosystem: 'npm' }), null);
  assert.equal(ghsaOf(rec({}), { since, kev, ecosystem: 'PyPI' }), null, 'another ecosystem\'s package is not this archive\'s');
  assert.deepEqual(ghsaOf(rec({ affected: [{ package: { ecosystem: 'npm', name: 'p' } }] }), { since, kev, ecosystem: 'npm' }).packages[0].ranges, [{ introduced: '0' }]);
});

test('G3 bounds as plain releases: a pre-release is its release, a post-release is after it, a last-affected pre-release ends before its release', () => {
  assert.deepEqual(plainBound('5.0.0-beta.32', 'x'), { v: '5.0.0', pre: true });
  assert.deepEqual(plainBound('3.12.0rc0', 'x'), { v: '3.12.0', pre: true });
  assert.deepEqual(plainBound('1.10.1.rc0', 'x'), { v: '1.10.1', pre: true });
  assert.deepEqual(plainBound('1.14.0.post1', 'x'), { v: '1.14.0.1', pre: false });
  assert.deepEqual(plainBound('2.0.0-rc.1.2', 'x'), { v: '2.0.0', pre: true });
  // CodeQL on PR #85: the old pattern took about 7 s on "0a" + 28 zeros + "x" and doubled with each zero; a bound from
  // the data must be read in linear time, and this one is still refused
  const t = process.hrtime.bigint();
  assert.throws(() => plainBound(`0a${'0'.repeat(5000)}x`, 'x'), /does not read/);
  assert.ok(process.hrtime.bigint() - t < 200_000_000n, 'read in well under 0.2 s');
  assert.throws(() => plainBound('1!2.0', 'x'), /does not read/);
  // only betas affected: no plain release is in it
  assert.equal(plainRange({ introduced: '5.0.0-beta.0', fixed: '5.0.0-beta.32' }, 'x'), null);
  assert.deepEqual(plainRange({ introduced: '0', fixed: '1.14.0.post1' }, 'x'), { introduced: '0', fixed: '1.14.0.1' });
  assert.deepEqual(plainRange({ introduced: '1.0.0', lastAffected: '2.0.0-rc.1' }, 'x'), { introduced: '1.0.0', fixed: '2.0.0', noFixedRelease: true });
  assert.deepEqual(plainRange({ introduced: '1.0.0' }, 'x'), { introduced: '1.0.0', fixed: null });
  // the post-release fix: 1.14.0 itself is affected
  const rule = { name: 'q', source: 's', ranges: [plainRange({ introduced: '0', fixed: '1.14.0.post1' }, 'x')] };
  assert.equal(judgePinned('1.14.0', rule).status, 'EXPOSED');
  assert.equal(judgePinned('1.14.1', rule).status, 'SAFE');
});

test('G4 judging: an open range is EXPOSED, never "before nothing"; each range names its own advisory; outside every range SAFE', () => {
  const rule = { name: 'q', source: 'A, B', ranges: [{ introduced: '1.0.0', fixed: '1.2.0', source: 'advisory A' }, { introduced: '3.0.0', fixed: null, source: 'advisory B' }, { introduced: '2.0.0', lastAffected: '2.1.0', source: 'advisory C' }] };
  const a = judgePinned('1.1.0', rule);
  assert.equal(a.status, 'EXPOSED'); assert.match(a.reason, /advisory A\); fixed in 1\.2\.0/);
  const b = judgePinned('9.0.0', rule);
  assert.equal(b.status, 'EXPOSED'); assert.match(b.reason, /3\.0\.0 to the latest release \(advisory B\); no fixed release is named/);
  const c = judgePinned('2.1.0', rule);
  assert.equal(c.status, 'EXPOSED'); assert.doesNotMatch(c.reason, /undefined/);
  assert.equal(judgePinned('2.1.1', rule).status, 'SAFE');
  assert.equal(judgePinned('1.2.0', rule).status, 'SAFE');
});

test('G5 the incident names every advisory in the snapshot that no other incident names, under every package and plain range it gives', () => {
  const text = readFileSync(INC_FILE, 'utf8');
  const others = new Set();
  for (const f of readdirSync(INCIDENTS).filter((n) => n.endsWith('.json') && n !== 'ghsa-critical.json')) for (const c of readFileSync(join(INCIDENTS, f), 'utf8').match(/CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}/g) ?? []) others.add(c);
  assert.ok(SNAP.ghsa.length > 100);
  const key = (eco, n) => (eco === 'PyPI' ? n.toLowerCase().replace(/[-_.]+/g, '-') : n);
  const rules = new Map([...INC.lockfiles.packages.map((p) => [`npm:${p.name}`, p]), ...INC.pyLockfiles.packages.map((p) => [`PyPI:${key('PyPI', p.name)}`, p])]);
  let checked = 0;
  for (const g of SNAP.ghsa) {
    if ([g.id, ...g.cves].some((c) => others.has(c))) { assert.ok(!INC.generatedFrom.advisories.includes(g.id), `${g.id} is named elsewhere`); continue; }
    assert.ok(text.includes(g.id), g.id);
    for (const p of g.packages) for (const raw of p.ranges) {
      const pr = plainRange(raw, g.id);
      if (!pr) continue;
      const r = rules.get(`${g.ecosystem}:${key(g.ecosystem, p.name)}`);
      assert.ok(r?.ranges.some((x) => x.introduced === pr.introduced && x.fixed === pr.fixed && x.lastAffected === pr.lastAffected && x.source.includes(g.id)), `${g.id} ${p.name} ${JSON.stringify(pr)}`);
      checked++;
    }
  }
  assert.ok(checked > 300, `${checked} ranges checked`);
});

test('G6 the coverage check: with the incident, no osv-ghsa gap; without it, every advisory it named is a gap; a CVE named elsewhere names its advisory', () => {
  const declined = JSON.parse(readFileSync(DECLINED, 'utf8'));
  const withIt = check({ snapshot: SNAP, named: namedCves(), declined, today: '2026-12-09' });
  assert.equal(withIt.gaps.filter((g) => g.source === 'osv-ghsa').length, 0);
  const d = join(dir, 'inc'); mkdirSync(d);
  for (const f of readdirSync(INCIDENTS).filter((n) => n.endsWith('.json') && n !== 'ghsa-critical.json')) copyFileSync(join(INCIDENTS, f), join(d, f));
  const without = check({ snapshot: SNAP, named: namedCves(d), declined, today: '2026-12-09' });
  const gaps = new Set(without.gaps.filter((g) => g.source === 'osv-ghsa').map((g) => g.key));
  for (const id of INC.generatedFrom.advisories) assert.ok(gaps.has(id), id);
  // named by a CVE alone: an advisory whose CVE another incident names, under a different id
  const viaCve = withIt.named.find((n) => n.source === 'osv-ghsa' && !n.incidents.includes('ghsa-critical'));
  assert.ok(viaCve, 'an advisory named through another incident');
});

test('G7 the command: an npm pin in a range EXPOSED, one past it SAFE, a Python pin in a range EXPOSED', () => {
  const plain = (p) => p.ranges.find((r) => r.fixed && !r.noFixedRelease && /^\d+\.\d+\.\d+$/.test(r.fixed) && /^\d+\.\d+\.\d+$/.test(r.introduced) && r.introduced !== r.fixed);
  const npm = INC.lockfiles.packages.find((p) => p.ranges.length === 1 && plain(p));
  const py = INC.pyLockfiles.packages.find((p) => p.ranges.length === 1 && plain(p));
  const nr = plain(npm), pr = plain(py);
  const proj = join(dir, 'p'), home = join(dir, 'home');
  for (const s of ['a', 'b', 'c']) mkdirSync(join(proj, s), { recursive: true });
  mkdirSync(home, { recursive: true });
  const lock = (pins) => JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': { name: 'x' }, ...Object.fromEntries(pins.map(([n, v]) => [`node_modules/${n}`, { version: v }])) } });
  writeFileSync(join(proj, 'a', 'package-lock.json'), lock([[npm.name, nr.introduced]]));
  writeFileSync(join(proj, 'b', 'package-lock.json'), lock([[npm.name, nr.fixed]]));
  writeFileSync(join(proj, 'c', 'requirements.txt'), `${py.name}==${pr.introduced}\n`);
  const { NODE_OPTIONS, ...rest } = process.env;
  const r = spawnSync(process.execPath, [...PRELOAD, BIN, '--incident', 'ghsa-critical', '--paths', proj, '--no-containers', '--json'], { encoding: 'utf8', env: { ...rest, WARDLATCH_TEST_OWN_DIR: dir, HOME: home, PATH: home }, maxBuffer: 64 * 1024 * 1024 });
  const rows = JSON.parse(r.stdout).results.filter((x) => x.incident === 'ghsa-critical');
  const row = (name, file) => rows.find((x) => x.name?.toLowerCase() === name.toLowerCase() && x.file.endsWith(file));
  const say = JSON.stringify(rows.map((x) => [x.name, x.version, x.status, x.file]));
  assert.equal(row(npm.name, join('a', 'package-lock.json'))?.status, 'EXPOSED', say);
  assert.equal(row(npm.name, join('b', 'package-lock.json'))?.status, 'SAFE', say);
  assert.equal(row(py.name, 'requirements.txt')?.status, 'EXPOSED', say);
  assert.equal(r.status, 1);
});
