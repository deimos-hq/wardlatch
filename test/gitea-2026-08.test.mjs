// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// gitea-2026-08 (coverage plan phase 2, 9 Dec 2026): CVE-2026-60004, Gitea 1.17.0 to before 1.27.1, from Homebrew.
// The affected range has a start: a Gitea older than 1.17.0 is outside it.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkVersionFiles } from '../lib/installs.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const RULE = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'gitea-2026-08.json'), 'utf8')).versionFiles;
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-gitea-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const keg = (formula, v) => {
  const root = join(dir, `r${n++}`), k = join(root, 'opt', 'homebrew', 'Cellar', formula, v);
  mkdirSync(join(k, 'libexec'), { recursive: true });
  mkdirSync(join(root, 'opt', 'homebrew', 'opt'), { recursive: true });
  symlinkSync(k, join(root, 'opt', 'homebrew', 'opt', formula));
  return checkVersionFiles(RULE, { root }).map((r) => r.status);
};

test('GT1 1.17.0 to before 1.27.1 is EXPOSED; the fix and releases before the range are not', () => {
  for (const v of ['1.17.0', '1.22.3', '1.27.0', '1.27.0_1']) assert.deepEqual(keg('gitea', v), ['EXPOSED'], v);
  for (const v of ['1.27.1', '1.28.0', '1.16.9']) assert.ok(!keg('gitea', v).includes('EXPOSED'), v);
});
