#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// D1 (owner, 9 Dec 2026: "go with your suggestion"): a Mac below its line's latest release stays REVIEW, and the line
// names the flaws Apple fixed in the releases it lacks. This writes `fixes` into each of macos-2026-11's `macosLines`:
// every CVE in Apple's notes for that line's releases in the coverage snapshot (the window), with the first release of
// the line that fixes it; CVEs CISA lists stay in `kev` (they make EXPOSED) and are left out here.
// Usage: node scripts/coverage/macos-fixes.mjs [snapshot] [incident]  (defaults: the test fixture, macos-2026-11)
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const snapPath = process.argv[2] ?? join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json');
const incPath = process.argv[3] ?? join(ROOT, 'lib', 'incidents', 'macos-2026-11.json');
const snap = JSON.parse(readFileSync(snapPath, 'utf8'));
const text = readFileSync(incPath, 'utf8');
const inc = JSON.parse(text);
const num = (v) => v.split('.').map(Number);
const cmp = (a, b) => { const x = num(a), y = num(b); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d; } return 0; };

// a CVE another incident names has its own check and its own line (CVE-2026-65339, apple-audio-2026-08): left out here,
// so this list never stands in for that check
const dir = dirname(incPath);
const elsewhere = new Set(readdirSync(dir).filter((n) => n.endsWith('.json') && join(dir, n) !== incPath).flatMap((n) => readFileSync(join(dir, n), 'utf8').match(/CVE-\d{4}-\d{4,}/g) ?? []));
let total = 0;
for (const line of inc.macosLines) {
  // every CVE CISA lists is left out, not only this line's: one may be reported by another check (CVE-2026-111497,
  // Brotli, has its own line in brotli-2026-10), and this list is the flaws CISA does not list
  const kev = new Set([...line.kev.map((k) => k.cve), ...inc.kev.map((k) => k.cve), ...snap.kev.map((k) => k.cve)]);
  const first = new Map();
  for (const r of snap.apple) {
    const m = /(\d+(?:\.\d+){0,3})$/.exec(r.name);
    if (!m || num(m[1])[0] !== line.major || cmp(m[1], line.latest) > 0) continue;
    for (const e of r.entries) for (const cve of e.cves) {
      if (kev.has(cve) || elsewhere.has(cve)) continue;
      const was = first.get(cve);
      if (!was || cmp(m[1], was.fixed) < 0) first.set(cve, { cve, fixed: m[1], component: e.component });
    }
  }
  line.fixes = [...first.values()].sort((a, b) => cmp(a.fixed, b.fixed) || a.cve.localeCompare(b.cve, undefined, { numeric: true }));
  total += line.fixes.length;
  console.log(`${line.name}: ${line.fixes.length} fixes (latest ${line.latest})`);
}
inc.fixesFrom = { read: snap.read, window: snap.since, note: 'macosLines[].fixes: written by scripts/coverage/macos-fixes.mjs from the coverage snapshot' };
// one fix per line, so the file stays readable and a regeneration diff shows exactly the fixes that changed
const out = JSON.stringify(inc, null, 2).replace(/\{\n\s+"cve": ("[^"]+"),\n\s+"fixed": ("[^"]+"),\n\s+"component": ("(?:[^"\\\\]|\\\\.)*")\n\s+\}/g, '{"cve": $1, "fixed": $2, "component": $3}');
writeFileSync(incPath, out + '\n');
console.log(`wrote ${total} line fixes to ${incPath}`);
