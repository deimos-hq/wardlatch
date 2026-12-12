// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// vite-2026-12 (coverage gap #113, 12 Dec 2026): CVE-2026-140097, listed by CISA on 11 Dec. The ranges come from Vite's
// own advisory GHSA-p4f5-76q4-ffq7, because GitHub's reviewed database (and so OSV, ghsa-critical and npm audit) did not
// carry it. Every line's last affected release and its fix are planted, plus the gaps between lines.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const PRELOAD = ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs')];
const ID = 'vite-2026-12';
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-vite-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));

const run = (pkg, version) => {
  const p = join(dir, `p-${pkg}-${version}`), home = join(dir, `home-${pkg}-${version}`);
  mkdirSync(p, { recursive: true }); mkdirSync(home, { recursive: true });
  writeFileSync(join(p, 'package.json'), JSON.stringify({ name: 'x', devDependencies: { [pkg]: version } }));
  writeFileSync(join(p, 'package-lock.json'), JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': { name: 'x', devDependencies: { [pkg]: version } }, [`node_modules/${pkg}`]: { version, dev: true } } }));
  const { NODE_OPTIONS, ...rest } = process.env;
  const r = spawnSync(process.execPath, [...PRELOAD, BIN, '--incident', ID, '--paths', p, '--no-containers', '--json'], { encoding: 'utf8', env: { ...rest, WARDLATCH_TEST_OWN_DIR: dir, HOME: home, PATH: home }, maxBuffer: 64 * 1024 * 1024 });
  const rows = JSON.parse(r.stdout).results.filter((x) => x.incident === ID);
  const mine = rows.filter((x) => new RegExp(`\\b${pkg}\\b`).test(`${x.what} ${x.reason}`));
  return { code: r.status, exposed: mine.some((x) => x.status === 'EXPOSED'), rows, mine };
};

test('VT1 the last affected release of every line is EXPOSED, with exit code 1', () => {
  for (const v of ['4.0.0', '5.4.11', '6.4.5', '7.0.0', '7.3.7', '8.0.0', '8.1.6', '8.2.0', '8.2.4', '8.3.0', '8.3.6']) {
    const r = run('vite', v);
    assert.ok(r.exposed, `vite ${v}`);
    assert.equal(r.code, 1, `vite ${v}: exit 1`);
  }
});

test('VT2 each fix, and releases before the range, are not EXPOSED', () => {
  for (const v of ['3.2.11', '6.4.6', '7.3.8', '8.1.7', '8.2.5', '8.2.6', '8.3.7', '8.4.0', '9.0.0']) assert.ok(!run('vite', v).exposed, `vite ${v}`);
});

test('VT3 vite-plus through 1.5.0 is EXPOSED; 1.5.1 is not; a look-alike name is not read as vite', () => {
  assert.ok(run('vite-plus', '1.5.0').exposed);
  assert.ok(run('vite-plus', '0.1.0').exposed);
  assert.ok(!run('vite-plus', '1.5.1').exposed);
  assert.ok(!run('vitex', '8.3.6').rows.some((x) => x.status === 'EXPOSED'));
});

test('VT4 the fix tells you to stop exposing the dev server and to rotate keys if it was reachable', () => {
  const r = run('vite', '8.3.6').mine.find((x) => x.status === 'EXPOSED');
  assert.match(JSON.stringify(r), /8\.3\.7/);
  assert.match(JSON.stringify(r), /--host/);
  assert.match(JSON.stringify(r), /rotate/);
});

test('VT5 the ranges are the advisory\'s (read 12 Dec 2026), and the incident carries CISA\'s row', () => {
  const inc = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', `${ID}.json`), 'utf8'));
  assert.deepEqual(inc.lockfiles.packages.map((p) => [p.name, p.ranges]), [
    ['vite', [{ introduced: '4.0.0', fixed: '6.4.6' }, { introduced: '7.0.0', fixed: '7.3.8' }, { introduced: '8.0.0', fixed: '8.1.7' }, { introduced: '8.2.0', fixed: '8.2.5' }, { introduced: '8.3.0', fixed: '8.3.7' }]],
    ['vite-plus', [{ introduced: '0.0.0', fixed: '1.5.1' }]],
  ]);
  assert.deepEqual(inc.kev, [{ cve: 'CVE-2026-140097', vendorProject: 'Vite', product: 'Vite', dateAdded: '2026-12-11', dueDate: '2026-12-14' }]);
});
