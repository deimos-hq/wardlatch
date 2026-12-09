// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// D1 (owner, 9 Dec 2026): a Mac below its line's latest release stays REVIEW (none of these flaws is in CISA's
// catalog), and the line names the flaws Apple fixed in the releases it lacks; --json carries all of them.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { macosUpdateRow } from '../lib/macos.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'macos-2026-11.json'), 'utf8'));
const today = new Date('2026-11-20T00:00:00Z');
const row = (v, b) => macosUpdateRow(INC, v, 'darwin', b, { today });
const KEV = new Set(JSON.parse(readFileSync(join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json'), 'utf8')).kev.map((k) => k.cve));

test('D1-1 below the latest: REVIEW, naming the later fixes; the text shows twelve and the count, --json all', () => {
  const r = row('26.7.2', '25H220');
  assert.equal(r.status, 'REVIEW');
  const want = INC.macosLines.find((l) => l.major === 26).fixes.filter((f) => f.fixed === '26.7.3').map((f) => f.cve);
  assert.ok(want.length > 0);
  assert.deepEqual(r.fixedLater.map((f) => f.cve).sort(), [...want].sort());
  assert.match(r.reason, new RegExp(`fix ${want.length} flaws? CISA does not list as exploited: CVE-`));
  const old = row('15.8.1', '24J100');
  assert.equal(old.status, 'REVIEW');
  assert.ok(old.fixedLater.length > 12);
  assert.match(old.reason, new RegExp(`and ${old.fixedLater.length - 12} more \\(all in --json\\)`));
  assert.equal(old.reason.match(/CVE-\d{4}-\d+/g).length, 12);
});

test('D1-2 at the latest there is nothing to list; below a KEV fix it is still EXPOSED', () => {
  assert.equal(row('26.7.3', '25H230').fixedLater, undefined);
  assert.equal(row('26.6.1', '25G100').status, 'EXPOSED');
});

test('D1-3 the lists hold no CVE CISA lists and none another incident names (each has its own check)', () => {
  const others = readFileSync(join(ROOT, 'lib', 'incidents', 'apple-audio-2026-08.json'), 'utf8');
  for (const l of INC.macosLines) for (const f of l.fixes) {
    assert.ok(!KEV.has(f.cve), f.cve);
    assert.ok(!others.includes(f.cve), `${f.cve} is apple-audio-2026-08's`);
    assert.ok(f.fixed.split('.')[0] == l.major, `${f.cve} fixed on its own line`);
  }
});
