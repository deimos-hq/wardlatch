// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Coverage plan phase 2 (9 Dec 2026): Langflow, Ray and MLflow, three exploited Python tools once declined as developer
// packages, read from each environment's .dist-info. Each case plants a version and says which CVEs it must report.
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
const inc = (id) => JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', `${id}.json`), 'utf8'));
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-pytools-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));

const run = (id, pkg, version) => {
  const env = join(dir, `${pkg}-${version}`);
  mkdirSync(join(env, 'lib', 'python3.12', 'site-packages', `${pkg}-${version}.dist-info`), { recursive: true });
  const home = join(dir, `home-${pkg}-${version}`);
  mkdirSync(home, { recursive: true });
  const { NODE_OPTIONS, ...rest } = process.env;
  const r = spawnSync(process.execPath, [...PRELOAD, BIN, '--incident', id, '--paths', env, '--no-containers', '--json'], { encoding: 'utf8', env: { ...rest, WARDLATCH_TEST_OWN_DIR: dir, HOME: home, PATH: home }, maxBuffer: 64 * 1024 * 1024 });
  const rows = JSON.parse(r.stdout).results.filter((x) => x.incident === id && x.what?.includes('.dist-info'));
  return { statuses: [...new Set(rows.map((x) => x.status))], cves: [...new Set(rows.flatMap((x) => x.reason.match(/CVE-\d{4}-\d+/g) ?? []))].sort(), rows };
};

test('PT1 Langflow: each version is told the flaws its range has; 1.10.1 carries every fix named', () => {
  assert.deepEqual(run('langflow-2026-08', 'langflow', '1.7.3').cves, ['CVE-2026-0770', 'CVE-2026-55255', 'CVE-2026-9198']);
  assert.deepEqual(run('langflow-2026-08', 'langflow', '1.7.4').cves, ['CVE-2026-55255', 'CVE-2026-9198'], 'past the last affected release of CVE-2026-0770');
  assert.deepEqual(run('langflow-2026-08', 'langflow', '1.9.1').cves, ['CVE-2026-9198']);
  assert.deepEqual(run('langflow-2026-08', 'langflow', '1.10.0').cves, ['CVE-2026-9198'], 'IBM: 1.0.0 through 1.10.0');
  assert.deepEqual(run('langflow-2026-08', 'langflow', '1.10.1').rows, []);
  const r = run('langflow-2026-08', 'langflow', '1.7.2').rows.find((x) => /CVE-2026-0770/.test(x.reason));
  assert.doesNotMatch(r.reason, /undefined/, 'a CVE with no fixed release still reads as a sentence');
});

test('PT2 Ray before 2.52.0 and MLflow 3.10.0 to before 3.15.0 are EXPOSED; their edges are not', () => {
  assert.deepEqual(run('ray-2026-08', 'ray', '2.51.1').statuses, ['EXPOSED']);
  assert.deepEqual(run('ray-2026-08', 'ray', '2.52.0').rows, []);
  assert.deepEqual(run('mlflow-2026-08', 'mlflow', '3.9.2').rows, [], 'before the affected range');
  assert.deepEqual(run('mlflow-2026-08', 'mlflow', '3.10.0').cves, ['CVE-2026-64849']);
  assert.deepEqual(run('mlflow-2026-08', 'mlflow', '3.14.1').cves, ['CVE-2026-64849']);
  assert.deepEqual(run('mlflow-2026-08', 'mlflow', '3.15.0').rows, []);
});

test('PT3 the ranges are the advisories\' (read 9 Dec 2026), and each incident carries CISA\'s rows', () => {
  const ranges = (id) => Object.fromEntries(inc(id).sitePackages.distVersions.map((d) => [d.cve, d.ranges]));
  assert.deepEqual(ranges('langflow-2026-08'), {
    'CVE-2026-9198': [{ introduced: '1.0.0', fixed: '1.10.1' }],
    'CVE-2026-55255': [{ introduced: '0.0.0', fixed: '1.9.1' }],
    'CVE-2026-0770': [{ introduced: '0.0.0', lastAffected: '1.7.3', fixed: 'a release after 1.7.3 (the record names none; 1.10.1 or later carries the other two fixes)' }],
  });
  assert.deepEqual(ranges('ray-2026-08'), { 'CVE-2025-62593': [{ introduced: '0.0.0', fixed: '2.52.0' }] });
  assert.deepEqual(ranges('mlflow-2026-08'), { 'CVE-2026-64849': [{ introduced: '3.10.0', fixed: '3.15.0' }] });
  for (const id of ['langflow-2026-08', 'ray-2026-08', 'mlflow-2026-08']) {
    assert.deepEqual(inc(id).kev.map((k) => k.cve), inc(id).sitePackages.distVersions.map((d) => d.cve).sort(), id);
  }
});
