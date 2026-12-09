// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// strapi-2026-10 (coverage plan phase 2, 9 Dec 2026): @strapi/strapi from 3.2.1 to before 4.8.0 in a lockfile.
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
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-strapi-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));

const status = (version) => {
  const p = join(dir, `p-${version}`), home = join(dir, `home-${version}`);
  mkdirSync(p, { recursive: true }); mkdirSync(home, { recursive: true });
  writeFileSync(join(p, 'package.json'), JSON.stringify({ name: 'x', dependencies: { '@strapi/strapi': version } }));
  writeFileSync(join(p, 'package-lock.json'), JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': { name: 'x', dependencies: { '@strapi/strapi': version } }, 'node_modules/@strapi/strapi': { version } } }));
  const { NODE_OPTIONS, ...rest } = process.env;
  const r = spawnSync(process.execPath, [...PRELOAD, BIN, '--incident', 'strapi-2026-10', '--paths', p, '--no-containers', '--json'], { encoding: 'utf8', env: { ...rest, WARDLATCH_TEST_OWN_DIR: dir, HOME: home, PATH: home }, maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(r.stdout).results.filter((x) => x.incident === 'strapi-2026-10' && /@strapi\/strapi/.test(`${x.what} ${x.reason}`)).map((x) => x.status);
};

test('ST1 @strapi/strapi 3.2.1 to before 4.8.0 is EXPOSED; the edges are not', () => {
  assert.ok(status('4.7.1').includes('EXPOSED'), 'the advisory\'s "through 4.7.1"');
  assert.ok(status('3.2.1').includes('EXPOSED'), 'the range starts at 3.2.1');
  assert.ok(!status('4.8.0').includes('EXPOSED'), 'the fix');
  assert.ok(!status('3.2.0').includes('EXPOSED'), 'before the range');
});

test('ST2 the rule is the advisory\'s, and the incident carries CISA\'s row', () => {
  const inc = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'strapi-2026-10.json'), 'utf8'));
  assert.deepEqual(inc.lockfiles.packages.map((p) => [p.name, p.ranges]), [['@strapi/strapi', [{ introduced: '3.2.1', fixed: '4.8.0' }]]]);
  assert.deepEqual(inc.kev.map((k) => k.cve), ['CVE-2023-22894']);
});
