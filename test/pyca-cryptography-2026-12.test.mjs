// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// pyca-cryptography-2026-03 had no test of its own until 12 Dec 2026: only the loops that run over every incident (it is
// listed, it never says SAFE when it cannot look). This plants each edge of the advisory's range (GHSA-m959-cc7f-wv43,
// 42.0.0 up to the fix in 46.0.6) in a stand-in Python environment and says what the check must report for it.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, realpathSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const PRELOAD = ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs')];
const ID = 'pyca-cryptography-2026-03';
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', `${ID}.json`), 'utf8'));
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-pyca-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));

const run = (version, pkg = 'cryptography') => {
  const env = join(dir, `${pkg}-${version}`);
  mkdirSync(join(env, 'lib', 'python3.12', 'site-packages', `${pkg}-${version}.dist-info`), { recursive: true });
  const home = join(dir, `home-${pkg}-${version}`);
  mkdirSync(home, { recursive: true });
  const { NODE_OPTIONS, ...rest } = process.env;
  const r = spawnSync(process.execPath, [...PRELOAD, BIN, '--incident', ID, '--paths', env, '--no-containers', '--json'], { encoding: 'utf8', env: { ...rest, WARDLATCH_TEST_OWN_DIR: dir, HOME: home, PATH: home }, maxBuffer: 1 << 26 });
  const all = JSON.parse(r.stdout).results.filter((x) => x.incident === ID);
  const rows = all.filter((x) => x.what?.includes('.dist-info'));
  return { code: r.status, all, rows, statuses: [...new Set(rows.map((x) => x.status))], cves: [...new Set(rows.flatMap((x) => x.reason.match(/CVE-\d{4}-\d+/g) ?? []))] };
};

test('PC1 42.0.0 and 46.0.5, the two ends of the range, are EXPOSED with CVE-2026-34073 and exit 1', () => {
  for (const v of ['42.0.0', '44.0.2', '46.0.5']) {
    const r = run(v);
    assert.deepEqual(r.statuses, ['EXPOSED'], v);
    assert.deepEqual(r.cves, ['CVE-2026-34073'], v);
    assert.equal(r.code, 1, `${v}: exit code 1 means something was exposed`);
    assert.match(r.rows[0].reason, /46\.0\.6/, `${v}: the fix names the release to move to`);
  }
});

test('PC2 just outside the range is not reported: 41.0.7 (before the verifier existed), 46.0.6 (the fix), 47.0.0', () => {
  for (const v of ['41.0.7', '46.0.6', '47.0.0']) {
    const r = run(v);
    assert.deepEqual(r.rows, [], v);
    assert.ok(!r.all.some((x) => x.status === 'EXPOSED'), `${v}: nothing EXPOSED`);
  }
});

test('PC3 another package with a vulnerable-looking version is not read as cryptography', () => {
  assert.deepEqual(run('44.0.0', 'cryptographyx').rows, []);
});

test('PC4 the range is the advisory\'s, read 12 Dec 2026: from 42.0.0, fixed in 46.0.6', () => {
  const d = INC.sitePackages.distVersions;
  assert.equal(d.length, 1);
  assert.equal(d[0].name, 'cryptography');
  assert.equal(d[0].cve, 'CVE-2026-34073');
  assert.deepEqual(d[0].ranges, [{ introduced: '42.0.0', fixed: '46.0.6' }]);
});
