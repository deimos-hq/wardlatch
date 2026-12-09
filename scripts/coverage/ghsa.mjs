// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Phase 3 (docs/COVERAGE-EXPANSION-PLAN.md): the source `osv-ghsa`. GitHub's reviewed advisories for npm and PyPI, read
// from the same OSV archives as osv-malicious (scripts/coverage/malicious.mjs reads both in one pass). In scope (the
// owner's choice of 9 Dec 2026, the rule Linux uses): an advisory published in the window, not withdrawn, that GitHub
// rates critical or whose CVE is in CISA's catalog. The rest of GitHub's advisories are a general dependency audit
// (npm audit, pip-audit), not this tool's job, and are not items. Named by the generated incident ghsa-critical.

export const SEVERE = 'CRITICAL';

/**
 * OSV range groups → [{ introduced, fixed? , lastAffected? }] as OSV gives them, one per introduced event, ended by the
 * fixed or last_affected event that follows it. A range with no end is kept with neither (affected from introduced on).
 * Throws on a group this reader does not understand (a GIT range, an event it does not know): a range read wrong is a
 * release judged wrong.
 */
export function rangesOf(groups, where) {
  const out = [];
  for (const g of groups ?? []) {
    if (g.type !== 'SEMVER' && g.type !== 'ECOSYSTEM') throw new Error(`${where}: a ${g.type} range: not read`);
    let open = null;
    for (const e of g.events ?? []) {
      const k = Object.keys(e);
      if (k.length !== 1) throw new Error(`${where}: an event with keys ${k.join(', ')}: not read`);
      if (e.introduced !== undefined) { if (open) out.push(open); open = { introduced: String(e.introduced) }; }
      else if (e.fixed !== undefined || e.last_affected !== undefined) {
        if (!open) throw new Error(`${where}: an end with no start: not read`);
        if (e.fixed !== undefined) open.fixed = String(e.fixed); else open.lastAffected = String(e.last_affected);
        out.push(open); open = null;
      } else if (e.limit === undefined) throw new Error(`${where}: an event ${k[0]}: not read`);
    }
    if (open) out.push(open);
  }
  return out;
}

/**
 * One OSV record → the advisory item it is, or null (not a GHSA- record, withdrawn, before `since`, or neither critical
 * nor in CISA's catalog). `kev`: the catalog's CVE numbers, all of them (an old CVE exploited now is in scope).
 * → { id, ecosystem, cves, severity, kev, packages: [{ name, ranges, versions? }], published, summary }
 */
export function ghsaOf(r, { since, kev, ecosystem }) {
  if (!r || typeof r.id !== 'string' || !r.id.startsWith('GHSA-')) return null;
  if (r.withdrawn) return null;
  const published = String(r.published ?? '').slice(0, 10);
  if (!(published >= since)) return null;
  const cves = [...new Set((r.aliases ?? []).filter((a) => /^CVE-\d{4}-\d{4,}$/.test(a)))].sort();
  const severity = String(r.database_specific?.severity ?? '');
  const inKev = cves.some((c) => kev.has(c));
  if (severity !== SEVERE && !inKev) return null;
  const packages = [];
  for (const a of r.affected ?? []) {
    if (a.package?.ecosystem !== ecosystem || !a.package?.name) continue;
    const ranges = rangesOf(a.ranges, `${r.id} ${a.package.name}`);
    const versions = Array.isArray(a.versions) && a.versions.length ? [...new Set(a.versions.map(String))] : undefined;
    // OSV: a package listed with no range and no version is affected in every release; never read as "none"
    if (!ranges.length && !versions) ranges.push({ introduced: '0' });
    packages.push({ name: a.package.name, ranges, ...(versions && !ranges.length ? { versions } : {}) });
  }
  if (!packages.length) return null;
  return { id: r.id, ecosystem, cves, severity, kev: inKev, packages, published, summary: String(r.summary ?? '').slice(0, 200) };
}
