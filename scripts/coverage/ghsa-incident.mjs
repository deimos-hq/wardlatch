#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Phase 3: writes lib/incidents/ghsa-critical.json from the coverage snapshot's `ghsa` items (the source osv-ghsa,
// scripts/coverage/ghsa.mjs): GitHub's npm and PyPI advisories in the window rated critical or in CISA's catalog. One
// rule per package name and ecosystem, its affected ranges from every advisory that lists it, each range naming its
// advisory. An advisory another incident already names (by its GHSA id or a CVE number) is left to that incident.
// Regenerate after each refresh; never edit by hand.
// Usage: node scripts/coverage/ghsa-incident.mjs [snapshot] [incident]
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ID_RE } from './check.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
/**
 * A range bound as Wardlatch's comparison of plain releases (X.Y.Z, lib/binaries.mjs cmp) must read it. A pre-release
 * (npm 5.0.0-beta.1, PyPI 8.1.0a1, 3.12.0rc0, .dev) comes before its release, so for plain releases it is that release;
 * a PyPI post-release X.postN comes after X, so it is X.N (X itself is below it). Anything else stops the generator: a
 * bound read wrong is a release judged wrong. → { v, pre }.
 */
export function plainBound(s, where) {
  let m;
  if (/^\d+(\.\d+)*$/.test(s)) return { v: s, pre: false };
  // the tag's number is digits straight after it, then groups each led by a separator: one way to read any string, so
  // no backtracking blow-up (CodeQL on PR #85: `(?:[.-]?\d+)*` could split "0a000…" exponentially many ways)
  if ((m = /^(\d+(?:\.\d+)*)(?:-|\.)?(?:a|b|c|rc|alpha|beta|canary|pre|preview|dev)\d*(?:[.-]\d+)*$/i.exec(s))) return { v: m[1], pre: true };
  if ((m = /^(\d+(?:\.\d+)*)\.post(\d+)$/i.exec(s))) return { v: `${m[1]}.${m[2]}`, pre: false };
  throw new Error(`${where}: a bound ${s} this generator does not read`);
}

/** One OSV range → the rule's range for plain releases, or null when no plain release is in it. */
export function plainRange(r, where) {
  const intro = plainBound(r.introduced, where).v;
  if (r.fixed !== undefined) {
    const fixed = plainBound(r.fixed, where).v;
    return cmpPlain(intro, fixed) < 0 ? { introduced: intro, fixed } : null;
  }
  if (r.lastAffected !== undefined) {
    const la = plainBound(r.lastAffected, where);
    // a pre-release as the last affected: the plain releases up to it are those below its release
    if (la.pre) return cmpPlain(intro, la.v) < 0 ? { introduced: intro, fixed: la.v, noFixedRelease: true } : null;
    return { introduced: intro, lastAffected: la.v };
  }
  return { introduced: intro, fixed: null };                      // no end: every release from introduced on
}
const cmpPlain = (a, b) => {
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d < 0 ? -1 : 1; }
  return 0;
};
const pyKey = (n) => n.toLowerCase().replace(/[-_.]+/g, '-');

function main() {
  const snapPath = process.argv[2] ?? join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json');
  const incPath = process.argv[3] ?? join(ROOT, 'lib', 'incidents', 'ghsa-critical.json');
  const snap = JSON.parse(readFileSync(snapPath, 'utf8'));
  const src = snap.sources.find((s) => s.id === 'osv-ghsa');
  if (!src) throw new Error(`${snapPath}: no osv-ghsa source; run scripts/coverage/refresh.mjs`);

  // ids other incidents name: their advisories are covered there (and a replay that removes that incident must show a gap)
  const incDir = dirname(incPath);
  const elsewhere = new Set();
  for (const f of readdirSync(incDir).filter((n) => n.endsWith('.json') && n !== basename(incPath))) for (const c of readFileSync(join(incDir, f), 'utf8').match(ID_RE) ?? []) elsewhere.add(c);

  const rules = { npm: new Map(), PyPI: new Map() };
  const named = [], left = [];
  for (const g of snap.ghsa) {
    if ([g.id, ...g.cves].some((c) => elsewhere.has(c))) { left.push(g.id); continue; }
    named.push(g.id);
    const label = `${g.id}${g.cves.length ? ` (${g.cves.join(', ')})` : ''}`;
    for (const p of g.packages) {
      if (p.versions) throw new Error(`${g.id} ${p.name}: a version list with no range: not read`);
      const key = g.ecosystem === 'PyPI' ? pyKey(p.name) : p.name;
      const r = rules[g.ecosystem].get(key) ?? { name: p.name, ids: [], ranges: [] };
      if (!r.ids.includes(label)) r.ids.push(label);
      for (const raw of p.ranges) {
        const pr = plainRange(raw, `${g.id} ${p.name}`);
        const range = pr && { ...pr, source: `GitHub's advisory ${label}` };
        if (range && !r.ranges.some((x) => JSON.stringify(x) === JSON.stringify(range))) r.ranges.push(range);
      }
      rules[g.ecosystem].set(key, r);
    }
  }
  const fixOf = (r) => {
    const fixed = [...new Set(r.ranges.filter((x) => x.fixed && !x.noFixedRelease).map((x) => x.fixed))].sort(cmpPlain);
    const none = r.ranges.some((x) => x.fixed === null || x.lastAffected !== undefined || x.noFixedRelease);
    return `Update ${r.name}${fixed.length ? ` to the fixed release of its line (${fixed.join(', ')}) or later` : ''}${none ? `${fixed.length ? '; ' : ' '}where an advisory names no fixed release, to a release after the last one it lists, or replace the package` : ''}, install, then rebuild and redeploy: the lockfile says what an install fetches, not what is running.`;
  };
  const list = (eco) => [...rules[eco].values()].filter((r) => r.ranges.length).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((r) => ({ name: r.name, source: r.ids.join(', '), ranges: r.ranges, fix: fixOf(r) }));
  const npm = list('npm'), pypi = list('PyPI');
  const read = snap.read.slice(0, 10);
  // CISA's rows for the CVEs named here (test K2: an incident whose CVE CISA lists carries exactly that row). From the
  // snapshot's rows in the window, or a whole catalog given as `--kev <file>` for a CVE CISA added before it
  const kevArg = process.argv.indexOf('--kev');
  const catalog = kevArg > 0 ? JSON.parse(readFileSync(process.argv[kevArg + 1], 'utf8')).vulnerabilities.map((v) => ({ cve: v.cveID, vendorProject: v.vendorProject, product: v.product, dateAdded: v.dateAdded, dueDate: v.dueDate })) : snap.kev;
  const kevRows = [];
  for (const g of snap.ghsa.filter((x) => x.kev && named.includes(x.id))) {
    for (const c of g.cves) {
      const row = catalog.find((k) => k.cve === c);
      if (row) { if (!kevRows.some((k) => k.cve === c)) kevRows.push({ cve: row.cve, vendorProject: row.vendorProject, product: row.product, dateAdded: row.dateAdded, dueDate: row.dueDate }); }
    }
    if (!g.cves.some((c) => kevRows.some((k) => k.cve === c))) throw new Error(`${g.id}: in CISA's catalog, but its row is not in the snapshot's window: pass --kev <the whole catalog>`);
  }
  kevRows.sort((a, b) => a.cve.localeCompare(b.cve, undefined, { numeric: true }));
  const bunNote = 'is Bun\'s lockfile, which this check does not read yet, so what it pins is not known: run npm audit or bun audit there';
  const inc = {
    id: 'ghsa-critical',
    type: 'lockfiles',
    title: `GitHub's critical (or exploited) npm and PyPI advisories since ${snap.since}: ${npm.length} npm and ${pypi.length} PyPI packages`,
    date: read,
    fixPublished: { date: null, why: 'many advisories, each with its own fix: every range names the release that fixes it' },
    summary: `GitHub's reviewed advisories for npm and PyPI published from ${snap.since} to ${read} that GitHub rates critical or whose CVE is in CISA's catalog: ${named.length} advisories over ${npm.length + pypi.length} packages (${left.length} more are named by other incidents). A lockfile that pins a release in an affected range is EXPOSED; a pin that is not a plain release (a pre-release, a 2-part Python version) is UNKNOWN. Generated by scripts/coverage/ghsa-incident.mjs.`,
    advisory: 'https://github.com/advisories?query=severity%3Acritical',
    sources: ['https://github.com/advisories', ...src.archives.map((a) => a.url)],
    ...(kevRows.length ? { kev: kevRows } : {}),
    generatedFrom: { read: snap.read, window: snap.since, archives: src.archives.map((a) => ({ ecosystem: a.ecosystem, records: a.records, inScope: a.inScope, recordsSha256: a.recordsSha256 })), advisories: named.sort() },
    lockfiles: { packages: npm, bunNote },
    pyLockfiles: { packages: pypi },
    safeText: `no lockfile pins a release in the affected range of a critical or exploited GitHub advisory for npm or PyPI (${snap.since} to ${read})`,
    notCovered: `Advisories rated high or lower (a general dependency audit: npm audit, pip-audit); advisories published before ${snap.since} or after ${read}; what is installed with no lockfile entry; global installs; other ecosystems.`,
  };
  // compact: one line per range
  const body = JSON.stringify(inc, null, 2).replace(/\{\n\s+"introduced": [^{}]*?\n\s+\}/g, (s) => s.replace(/\n\s+/g, ' ').replace(/\{ /, '{').replace(/ \}$/, '}'));
  writeFileSync(incPath, body + '\n');
  console.log(`wrote ${incPath}: npm ${npm.length} packages, PyPI ${pypi.length} packages, from ${named.length} advisories (${left.length} named elsewhere: ${left.join(', ')})`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
