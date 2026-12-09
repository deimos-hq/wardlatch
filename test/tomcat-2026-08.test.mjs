// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// tomcat-2026-08 (coverage plan phase 2, 9 Dec 2026): CVE-2026-34486 is in exactly 11.0.20, 10.1.53 and 9.0.116.
// judgeVersion's `badVersions` makes only those EXPOSED; an older release is outside this flaw, not "below a fix".
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkVersionFiles } from '../lib/installs.mjs';
import { judgeVersion } from '../lib/binaries.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const RULE = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'tomcat-2026-08.json'), 'utf8')).versionFiles;
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-tomcat-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const keg = (formula, v) => {
  const root = join(dir, `r${n++}`), k = join(root, 'opt', 'homebrew', 'Cellar', formula, v);
  mkdirSync(join(k, 'libexec'), { recursive: true });
  mkdirSync(join(root, 'opt', 'homebrew', 'opt'), { recursive: true });
  symlinkSync(k, join(root, 'opt', 'homebrew', 'opt', formula));
  return checkVersionFiles(RULE, { root }).map((r) => r.status);
};

test('TC1 the three affected releases are EXPOSED, wherever Homebrew put them; their fixes and older releases are not', () => {
  assert.deepEqual(keg('tomcat', '11.0.20'), ['EXPOSED']);
  assert.deepEqual(keg('tomcat@10', '10.1.53'), ['EXPOSED']);
  assert.deepEqual(keg('tomcat@9', '9.0.116'), ['EXPOSED']);
  assert.deepEqual(keg('tomcat@9', '9.0.116_1'), ['EXPOSED'], 'a Homebrew revision of the same release');
  for (const [f, v] of [['tomcat', '11.0.21'], ['tomcat@10', '10.1.54'], ['tomcat@9', '9.0.117'], ['tomcat', '11.0.19'], ['tomcat@9', '9.0.100']]) {
    assert.ok(!keg(f, v).includes('EXPOSED'), `${f} ${v}`);
  }
});

test('TC2 badVersions: exact releases only, with the fix named; an unreadable version is still UNKNOWN', () => {
  const r = judgeVersion('10.1.53', RULE);
  assert.equal(r.status, 'EXPOSED');
  assert.match(r.reason, /one of the affected releases \(11\.0\.20, 10\.1\.53, 9\.0\.116\); fixed in 11\.0\.21, 10\.1\.54 and 9\.0\.117/);
  assert.equal(judgeVersion('10.1.52', RULE).status, 'SAFE');
  assert.match(judgeVersion('10.1.52', RULE).reason, /not one of the affected releases/);
  assert.equal(judgeVersion('11.0.200', RULE).status, 'SAFE', 'compared as numbers, not as a prefix');
  assert.equal(judgeVersion('latest', RULE).status, 'UNKNOWN');
});
