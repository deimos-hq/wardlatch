#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The one network step of the coverage check (docs/COVERAGE-PROTOCOL.md): fetch the sources, read each one whole, and
// write test/support/fixtures/coverage-snapshot.json. The check itself (scripts/coverage/check.mjs, run by
// test/coverage-protocol.test.mjs) reads only that file, so CI needs no network.
//
//   node scripts/coverage/refresh.mjs [--months 6] [--out test/support/fixtures/coverage-snapshot.json]
//
// Sources, each read whole or nothing is written:
//   1. Apple's security releases index, support.apple.com/en-us/100100, and the notes page of every macOS release it
//      lists in the window (parseNotes refuses a page whose CVE numbers are not all placed in an entry);
//   2. CISA's Known Exploited Vulnerabilities feed (its `count` must equal the rows read, as scripts/kev-snapshot.mjs
//      requires), keeping every row added in the window;
//   3. CERT/CC's vulnerability notes in the equivalence class, with their vulnerability rows and vendors;
//   4. Ubuntu's CVE records from OSV's archive (osv-ubuntu, owner's choice L1 of 9 Dec 2026): every record in the zip is
//      parsed (the zip's own entry count must equal the entries walked), and the ones in scope (scripts/coverage/ubuntu.mjs)
//      are kept. --ubuntu-zip <file> reads an archive already downloaded; --keep-ubuntu-zip <file> keeps the download,
//      for scripts/coverage/ubuntu-data.mjs, which writes the linux-kernel and ubuntu-packages incidents from it.
//   5. OSV's npm and PyPI archives, read once each for two sources: osv-malicious (MAL- records) and osv-ghsa (GitHub's
//      advisories rated critical or in CISA's catalog). Then run malicious-incident.mjs and ghsa-incident.mjs.
// Every request asks for one Accept type and goes through getRetry (5 tries, then a loud stop with nothing written).
// Wardlatch itself never runs this: it is a maintainer's step, like scripts/kev-snapshot.mjs.
import { writeFileSync, createWriteStream, mkdtempSync, rmSync, copyFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseIndex, parseNotes, macApplicable, CVE_RE } from './apple-notes.mjs';
import { EQUIVALENCE } from './check.mjs';
import { eachEntry } from './zip.mjs';
import { scopeOf } from './ubuntu.mjs';import { readArchive, urlOf as malUrl, ECOSYSTEMS as MAL_ECOSYSTEMS } from './malicious.mjs';


const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const INDEX = 'https://support.apple.com/en-us/100100';
const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const VINCE = 'https://kb.cert.org/vuls/api/';
const UBUNTU = 'https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip';

const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i < 0 ? d : args[i + 1]; };
const months = Number(opt('--months', '6'));
const out = opt('--out', join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json'));
if (!Number.isInteger(months) || months < 1 || months > 36) { console.error('--months: a whole number from 1 to 36'); process.exit(2); }

const now = new Date();
const sinceDate = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - months, now.getUTCDate()));
const since = sinceDate.toISOString().slice(0, 10);

// One accept type per request. MEASURED 16 Nov 2026: support.apple.com/en-us/149042 (Tahoe 26.7) answered 404 to
// "text/html,application/json" and 200 to "text/html", so the refresh could not be run at all.
async function get(url, accept = url.startsWith('https://support.apple.com/') ? 'text/html' : 'application/json') {
  const r = await fetch(url, { headers: { 'user-agent': 'wardlatch-coverage-refresh', accept }, redirect: 'follow' });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.text();
}

// MEASURED 16 Nov 2026: Apple's notes pages answer HTTP 404 to Node now and then for a page that exists (curl had 200;
// 3 and then 2 retries were needed). A bounded retry with backoff (2, 4, 8, 16 s); a page that still fails after the
// last try stops the refresh loudly and nothing is written, so a short read never becomes a snapshot.
const TRIES = 5;
async function getRetry(url) {
  for (let i = 1; ; i++) {
    try { return await get(url); } catch (e) {
      if (i >= TRIES) throw new Error(`${e.message}, ${TRIES} tries: the source was not read whole, nothing written`);
      console.error(`${url}: ${e.message}; try ${i + 1} of ${TRIES} in ${2 ** i} s`);
      await new Promise((r) => setTimeout(r, 1000 * 2 ** i));
    }
  }
}

const index = parseIndex(await getRetry(INDEX));
// the index must reach back past the window, or the window was not read whole
if (index.at(-1).date > since) throw new Error(`the index's oldest row is ${index.at(-1).date}, after the window's start ${since}: not read whole`);
// Every row in the window is either read (a release that runs on a Mac: macOS, Safari, Xcode, Mac apps) or recorded as
// skipped with its "Available for" column, so check.mjs can tell a skipped Mac product (pattern P4; release/0.1.19-
// candidate: the read took macOS rows only, and Xcode 27.2's fixes were never items).
const allInWindow = index.filter((r) => r.date >= since);
const inWindow = allInWindow.filter(macApplicable);
const skipped = allInWindow.filter((r) => !macApplicable(r)).map((r) => ({ name: r.name, date: r.date, availableFor: r.availableFor }));
const releases = [];
for (const r of inWindow) {
  if (!r.url) { releases.push({ name: r.name, date: r.date, url: '', availableFor: r.availableFor, noCves: true, entries: [] }); continue; }
  const n = parseNotes(await getRetry(r.url));
  if (n.title !== r.name) throw new Error(`${r.url}: the page is titled "${n.title}", the index says "${r.name}"`);
  releases.push({ name: r.name, date: r.date, url: r.url, availableFor: r.availableFor, entries: n.entries.map((e) => ({ component: e.component, impact: e.impact, description: e.description, cves: e.cves })) });
  console.error(`${r.name} (${r.date}): ${n.entries.length} entries, ${n.cves.length} CVEs`);
}

const feed = JSON.parse(await getRetry(KEV));
const rows = feed.vulnerabilities;
if (!Array.isArray(rows) || !rows.length || feed.count !== rows.length) throw new Error(`KEV feed says count ${feed.count} and holds ${Array.isArray(rows) ? rows.length : 'no'} rows: not a whole catalog`);
const kev = rows.filter((v) => v.dateAdded >= since)
  .map((v) => ({ cve: v.cveID, vendorProject: v.vendorProject, product: v.product, dateAdded: v.dateAdded, dueDate: v.dueDate, name: v.vulnerabilityName }))
  .sort((a, b) => (a.dateAdded === b.dateAdded ? a.cve.localeCompare(b.cve) : a.dateAdded < b.dateAdded ? 1 : -1));

// 3. CERT/CC's vulnerability notes (16 Nov 2026, docs/PATTERN-IDENTITY-EQUIVALENCE.md): every monthly listing in the
// window, read whole (each month answers with a list), and for every note in the equivalence class its vulnerability
// rows and its vendors, so that a CVE number printed only in a vendor's addendum (VU#604762's yarn CVE-2026-11313) or
// in a reference is still an item.
const vuMonths = [];
for (let d = new Date(Date.UTC(sinceDate.getUTCFullYear(), sinceDate.getUTCMonth(), 1)); d <= now; d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1))) vuMonths.push(`${d.getUTCFullYear()}/${String(d.getUTCMonth() + 1).padStart(2, '0')}`);
const cert = [];
let notesRead = 0;
const cvesIn = (...texts) => [...new Set(texts.flatMap((t) => JSON.stringify(t ?? '').match(CVE_RE) ?? []))].sort();
for (const m of vuMonths) {
  const list = JSON.parse(await getRetry(`${VINCE}${m}/`));
  if (!Array.isArray(list)) throw new Error(`${VINCE}${m}/: not a list of notes: not read whole`);
  notesRead += list.length;
  for (const n of list) {
    if ((n.datefirstpublished ?? n.publicdate ?? '') < since) continue;
    if (!EQUIVALENCE.test(`${n.name}\n${n.overview}`)) continue;
    const vuls = JSON.parse(await getRetry(`${VINCE}${n.idnumber}/vuls/`));
    const vendors = JSON.parse(await getRetry(`${VINCE}${n.idnumber}/vendors/`));
    if (!Array.isArray(vuls) || !Array.isArray(vendors)) throw new Error(`${n.vuid}: its vulnerability rows or vendors are not lists: not read whole`);
    cert.push({ id: n.vuid, name: n.name, published: (n.datefirstpublished ?? '').slice(0, 10), url: `https://kb.cert.org/vuls/id/${n.idnumber}`,
      cves: cvesIn(n.cveids, n.overview, n.public, vuls.map((v) => [v.cve && `CVE-${v.cve}`, v.description]), vendors.map((v) => [v.statement, v.addendum, v.references])), vulsRead: true, vendorsRead: true });
    console.error(`${n.vuid} (${n.datefirstpublished?.slice(0, 10)}): in the equivalence class, ${cert.at(-1).cves.length} CVEs`);
  }
}

// 4. Ubuntu's records (osv-ubuntu). About 1 GB: streamed to a temporary file, then every entry read and parsed.
async function download(url, file) {
  for (let i = 1; ; i++) {
    try {
      const r = await fetch(url, { headers: { 'user-agent': 'wardlatch-coverage-refresh', accept: 'application/zip' } });
      if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
      await pipeline(Readable.fromWeb(r.body), createWriteStream(file));
      return file;
    } catch (e) {
      if (i >= TRIES) throw new Error(`${e.message}, ${TRIES} tries: the source was not read whole, nothing written`);
      console.error(`${url}: ${e.message}; try ${i + 1} of ${TRIES} in ${2 ** i} s`);
      await new Promise((res) => setTimeout(res, 1000 * 2 ** i));
    }
  }
}
let zipFile = opt('--ubuntu-zip', '');
const tmp = mkdtempSync(join(tmpdir(), 'wardlatch-osv-'));
if (!zipFile) zipFile = await download(UBUNTU, join(tmp, 'Ubuntu-all.zip'));
const kevAll = new Set(rows.map((v) => v.cveID));
const ubuntu = [];
let ubuntuRecords = 0;
const zipHash = createHash('sha256');
const zipEntries = eachEntry(zipFile, (name, data) => {
  if (!name.endsWith('.json')) throw new Error(`${UBUNTU}: an entry that is not a record (${name}): not read`);
  zipHash.update(data);
  const s = scopeOf(JSON.parse(data.toString("utf8")), { since, kev: kevAll, kevWindow: new Set(kev.map((k) => k.cve)) });
  ubuntuRecords++;
  if (s) ubuntu.push(s);
});
ubuntu.sort((a, b) => a.cve.localeCompare(b.cve));
if (opt('--keep-ubuntu-zip', '')) copyFileSync(zipFile, opt('--keep-ubuntu-zip', ''));
console.error(`osv-ubuntu: ${ubuntuRecords} records read, ${ubuntu.length} in scope since ${since}`);

// 5. OSV's malicious-package records for npm and PyPI (osv-malicious, phase 3): about 260 MB, each archive read whole.
const malRead = [];
for (const eco of MAL_ECOSYSTEMS) {
  const file = opt(`--${eco.toLowerCase()}-zip`, '') || await download(malUrl(eco), join(tmp, `${eco}-all.zip`));
  const r = readArchive(file, eco, since, { kev: kevAll });
  malRead.push({ ecosystem: eco, url: malUrl(eco), entries: r.entries, records: r.records, inScope: r.items.length, ghsaInScope: r.ghsa.length, recordsSha256: r.sha256, items: r.items, ghsa: r.ghsa });
  console.error(`osv-ghsa: ${eco}: ${r.ghsa.length} GitHub advisories since ${since}, critical or in CISA's catalog`);
  console.error(`osv-malicious: ${eco}: ${r.records} records read, ${r.items.length} MAL- records since ${since}`);
}
rmSync(tmp, { recursive: true, force: true });

const snapshot = {
  read: now.toISOString().slice(0, 19) + 'Z',
  since,
  sources: [
    { id: 'apple-macos', url: INDEX, indexRows: index.length, indexOldest: index.at(-1).date, releasesInWindow: allInWindow.length, macReleasesInWindow: inWindow.length, skipped },
    { id: 'cisa-kev', url: KEV, catalogVersion: feed.catalogVersion, dateReleased: feed.dateReleased, count: feed.count, read: rows.length, inWindow: kev.length },
    { id: 'cert-vu', url: VINCE, months: vuMonths, monthsInWindow: vuMonths.length, notesRead, inClass: cert.length },
    { id: 'osv-ubuntu', url: UBUNTU, entries: zipEntries, records: ubuntuRecords, inScope: ubuntu.length, recordsSha256: zipHash.digest('hex') },
    { id: 'osv-malicious', url: MAL_ECOSYSTEMS.map(malUrl).join(' + '), archives: malRead.map(({ items, ghsa, ghsaInScope, ...a }) => a) },
    { id: 'osv-ghsa', url: MAL_ECOSYSTEMS.map(malUrl).join(' + '), scope: 'GitHub advisories rated critical, or with a CVE in CISA\'s catalog', archives: malRead.map(({ items, ghsa, inScope, ghsaInScope, ...a }) => ({ ...a, inScope: ghsaInScope })) },
  ],
  apple: releases,
  kev,
  cert,
  ubuntu,
  malicious: malRead.flatMap((a) => a.items),
  ghsa: malRead.flatMap((a) => a.ghsa),
};
writeFileSync(out, JSON.stringify(snapshot, null, 1) + '\n');
console.error(`wrote ${out}: ${releases.length} Mac releases (${skipped.length} other Apple rows skipped) since ${since}, ${releases.reduce((n, r) => n + r.entries.length, 0)} entries; ${kev.length} KEV rows (catalog ${feed.catalogVersion})`);
