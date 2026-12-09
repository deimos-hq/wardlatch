// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Phase 3 (docs/COVERAGE-EXPANSION-PLAN.md): the source `osv-malicious`. OSV's MAL- records for npm and PyPI
// (OpenSSF's malicious-packages data: typosquats, hijacked releases, packages that were malware from the start; almost
// none has a CVE). Read whole from OSV's per-ecosystem archives; every record published in the window and not withdrawn
// is in scope (class `malicious`), named by the generated incident malicious-packages or declined.
import { createHash } from 'node:crypto';
import { eachEntry } from './zip.mjs';

export const ECOSYSTEMS = ['npm', 'PyPI'];
export const urlOf = (eco) => `https://osv-vulnerabilities.storage.googleapis.com/${eco}/all.zip`;

/**
 * One OSV record → the malicious item it is, or null (not a MAL- record, withdrawn, or published before `since`).
 * → { id, ecosystem, packages: [{ name, versions: [..] | null }], published }. `versions: null` means every release:
 * the record lists none and gives a range from the first release with no end (the package was malware throughout).
 * A range with an end is listed as `ranges`, kept as OSV gives it, never widened to "every release".
 */
export function maliciousOf(r, { since }) {
  if (!r || typeof r.id !== 'string' || !r.id.startsWith('MAL-')) return null;
  if (r.withdrawn) return null;
  const published = String(r.published ?? '').slice(0, 10);
  if (!(published >= since)) return null;
  const packages = [];
  for (const a of r.affected ?? []) {
    const name = a.package?.name;
    if (!name || !ECOSYSTEMS.includes(a.package?.ecosystem)) continue;
    const versions = Array.isArray(a.versions) && a.versions.length ? [...new Set(a.versions.map(String))].sort() : null;
    // a range group, judged on its own: from the first release ("0") with no end means every release
    const whole = (a.ranges ?? []).some((g) => { const ev = g.events ?? []; return ev.some((e) => e.introduced === '0') && !ev.some((e) => e.fixed !== undefined || e.last_affected !== undefined || e.limit !== undefined); });
    // OSV: a release is affected if the list OR a range names it, so an open range from the first release wins over a list
    if (whole) packages.push({ name, versions: null });
    else if (versions) packages.push({ name, versions });
    else packages.push({ name, versions: [], ranges: a.ranges ?? [] });
  }
  if (!packages.length) return null;
  const eco = r.affected.find((a) => ECOSYSTEMS.includes(a.package?.ecosystem)).package.ecosystem;
  return { id: r.id, ecosystem: eco, packages, published };
}

/** Read one archive whole → { entries, records, sha256, items }; throws on an entry that is not a JSON record. */
export function readArchive(zipFile, eco, since) {
  const hash = createHash('sha256');
  const items = [];
  let records = 0;
  const entries = eachEntry(zipFile, (name, data) => {
    if (!name.endsWith('.json')) throw new Error(`${urlOf(eco)}: an entry that is not a record (${name}): not read`);
    hash.update(data);
    records++;
    const m = maliciousOf(JSON.parse(data.toString('utf8')), { since });
    if (m) items.push(m);
  });
  items.sort((a, b) => a.id.localeCompare(b.id, undefined, { numeric: true }));
  return { entries, records, sha256: hash.digest('hex'), items };
}
