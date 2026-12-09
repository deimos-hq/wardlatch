// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// What Apple's own fix for /etc/ssl/cert.pem means for this Mac. Apple's page on the eMudhra incident
// (support.apple.com/en-us/149555, as of 9 Nov 2026) says macOS 27.2.1, 26.7.3 and 15.8.3 remove the two withdrawn
// roots from /etc/ssl/cert.pem, "along with three other eMudhra root CA certificates", and that on those releases the
// built-in command-line tools stop accepting the 12 compromised certificates ("Starting in macOS 27.2.1 [...] macOS
// 26.7.3 and macOS 15.8.3 also include this protection").
//
// None of this decides a verdict. The trust check's verdict is what the runtime itself does when it is asked to
// connect to the test hosts (lib/probe.mjs); a version number says what Apple shipped, not what is in the file now,
// and nobody has measured what an update to one of those releases does to a cert.pem changed by hand. The macOS
// version chooses only which fix text an EXPOSED row carries, and the three other roots are a note, never a status.
// 0.1.17: one of the three, emSign Root CA - G1, is the root above six RSA TLS CAs eMudhra revoked on 7 Nov 2026
// (the incident's rsaRevocation and reviewKeys). A cert.pem or a copy of it holding G1, or one of those CAs, is a
// REVIEW line (certPemReviewRow, backupRows): it informs and never moves the exit code, and it is never EXPOSED.
import { X509Certificate, createHash } from 'node:crypto';
import { readText } from './files.mjs';
import { safe, saw } from './report.mjs';
import { effectiveNow, staleList } from './clock.mjs';

export const SYSTEM_VERSION_PLIST = '/System/Library/CoreServices/SystemVersion.plist';

/** ProductVersion from the text of SystemVersion.plist, or '' when it isn't there in a form read here. */
export function productVersion(text) {
  const m = /<key>\s*ProductVersion\s*<\/key>\s*<string>\s*(\d+(?:\.\d+){0,3})\s*<\/string>/.exec(String(text ?? ''));
  return m ? m[1] : '';
}

/** This Mac's macOS version, read from the file (no program is run), or '' when it can't be read. */
export const readMacosVersion = (file = SYSTEM_VERSION_PLIST) => productVersion(readText(file, 64 * 1024));

/** ProductBuildVersion from the text of SystemVersion.plist (26B131), or '' when it isn't there in a form read here. */
export function productBuild(text) {
  const m = /<key>\s*ProductBuildVersion\s*<\/key>\s*<string>\s*([0-9A-Za-z]{1,16})\s*<\/string>/.exec(String(text ?? ''));
  return m ? m[1] : '';
}

/** Apple's beta builds end in a lowercase letter (macOS 27.3 beta 1 is 26C5035r); its releases don't (27.2.1 is 26B131). */
export const isBetaBuild = (build) => /^\d+[A-Z]\d+[a-z]$/.test(String(build ?? ''));
/** A release build, by allow-list (the re-review's R1): digits, one capital letter, digits (26B131). Anything else that
 *  was read, a beta or a shape Apple doesn't give a release (26C5035R, 24J, A1), is not one, and fails closed. */
export const isReleaseBuild = (build) => /^\d+[A-Z]\d+$/.test(String(build ?? ''));

/** 0.1.18 (an independent review's B2): the version and the build, from the one file. → { version, build } ('' each when
 *  unread). A beta of the next point release carries that release's number, so the version alone made 27.3 beta 1
 *  (seeded 3 Nov, before 27.2.1) read as past 27.2.1. */
export function readMacosRelease(file = SYSTEM_VERSION_PLIST) {
  const text = readText(file, 64 * 1024);
  return { version: productVersion(text), build: productBuild(text) };
}

/**
 * The version the eMudhra and Brotli notes and rows are judged on (appleFixState): the version itself for a release, and
 * for a beta the version with its build after it ("27.3 (beta build 26C5035r)"), which appleFixState can't place, so a
 * beta is never "fixed" on the strength of its number: the Brotli row is UNKNOWN, not SAFE, and the built-in tools'
 * file is not read in place of their control. Contained: no rule of those checks changes for a release.
 */
export const appleVersionLabel = ({ version, build }) => {
  if (!version || !build || isReleaseBuild(build)) return version;
  // a build that was read and is not a release's: a beta, or a shape Apple doesn't use for one (R1). An unread build is
  // left as before (the re-review's R3 is not taken: plists without the key, which no real Mac has, keep their verdicts)
  return isBetaBuild(build) ? `${version} (beta build ${build})` : `${version} (build ${build}, not a release build)`;
};

const parts = (v) => String(v).split('.').map(Number);
// -1, 0 or 1; a missing part counts as 0 (27.2 is 27.2.0)
function compare(a, b) {
  const x = parts(a), y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * Where `version` stands against the releases Apple names as removing the roots (`releases`, one per major version,
 * newest first: ['27.2.1', '26.7.3', '15.8.3']):
 *   'fixed'       at or past the release Apple names for its major version, or a major version newer than all of them
 *                 (Apple: "Starting in macOS 27.2.1")
 *   'before-fix'  a major version Apple names, below its release: updating within it gets the fix
 *   'no-release'  a major version older than every one Apple names (macOS 14 and earlier): Apple names no update for it
 *   'unknown'     no version, or not one this table can place (16 to 25 were never macOS versions)
 */
export function appleFixState(version, releases) {
  const v = String(version ?? '');
  if (!/^\d+(\.\d+){0,3}$/.test(v) || !Array.isArray(releases) || !releases.length) return 'unknown';
  const major = parts(v)[0];
  const majors = releases.map((r) => parts(r)[0]);
  const named = releases.find((r) => parts(r)[0] === major);
  if (named) return compare(v, named) >= 0 ? 'fixed' : 'before-fix';
  if (major > Math.max(...majors)) return 'fixed';
  if (major < Math.min(...majors)) return 'no-release';
  return 'unknown';
}

/**
 * The fix text for an EXPOSED trust row. `appleFix` is the incident's record of Apple's fix ({ fixKeys, releases });
 * `macos` the version read on this Mac. Off macOS, and for every runtime Apple's fix does not cover, it is the text it
 * always was. The macOS version is put into the text where it says {macos}.
 */
export function trustFix(inc, rt, { os, macos = '' } = {}) {
  if (rt.fixKey) return inc.fixes[rt.fixKey];
  if (rt.kind === 'macos-system') return inc.fixes['macos-system'];
  if (rt.system) return inc.fixes['curl:linux'];
  const key = inc.fixes[`${rt.kind}:${rt.bin}:${os}`] !== undefined ? `${rt.kind}:${rt.bin}:${os}` : '';
  if (key && os === 'darwin' && inc.appleFix?.fixKeys?.includes(key)) {
    const state = appleFixState(macos, inc.appleFix.releases);
    const text = inc.fixes[`${key}:${state}`] ?? inc.fixes[key];
    return text.replaceAll('{macos}', macos || 'unknown');
  }
  return inc.fixes[key] ?? inc.fixes[`${rt.kind}:${os}`] ?? inc.fixes[rt.kind];
}

// Each block from a BEGIN line to its END line, read line by line (a regex over the whole file went quadratic on a
// BEGIN line with no END, a stall a review measured at 2 s for 512 KB). `trusted`: a BEGIN TRUSTED CERTIFICATE block,
// which LibreSSL loads as a trust anchor too and node:crypto does not read; it is counted as unreadable, never skipped.
// Only PEM blocks between BEGIN/END lines are seen. A certificate present as marker-less base64 or raw DER is neither
// read nor counted unreadable, because no TLS library loads a CA from a marker-less blob; a file with no readable PEM
// block at all is read === 0, which the callers treat as "could not be tested", never SAFE.
function pemBlocks(text) {
  const out = []; let cur = null;
  for (const line of String(text ?? '').split(/\r?\n/)) {
    // TRUSTED and the old X509 label are loaded as certificates by LibreSSL and OpenSSL, and node:crypto reads neither
    const begin = /^-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----\s*$/.exec(line);
    if (begin) { if (cur) out.push({ ...cur, broken: true }); cur = { lines: [line], trusted: !!begin[1] }; continue; }
    if (!cur) continue;
    cur.lines.push(line);
    if (/^-----END (TRUSTED |X509 )?CERTIFICATE-----\s*$/.test(line)) { out.push({ text: cur.lines.join('\n'), trusted: cur.trusted }); cur = null; }
  }
  if (cur) out.push({ ...cur, broken: true });
  return out;
}
const hex = (fp) => String(fp).replace(/:/g, '').toUpperCase();

/**
 * Which of `roots` ({ name, sha256 }) the PEM text holds, by SHA-256 fingerprint, with how many certificates were read
 * and how many could not be: { held: [names], read, unreadable }. A note only (see the top of this file).
 */
export function rootsHeld(text, roots) {
  const want = new Map(roots.map((r) => [hex(r.sha256), r.name]));
  const held = new Set(); let read = 0, unreadable = 0;
  for (const block of pemBlocks(text)) {
    let fp;
    if (block.trusted || block.broken) { unreadable++; continue; }
    try { fp = hex(new X509Certificate(block.text).fingerprint256); } catch { unreadable++; continue; }
    read++;
    if (want.has(fp)) held.add(want.get(fp));
  }
  return { held: roots.map((r) => r.name).filter((n) => held.has(n)), read, unreadable };
}

/**
 * What a CA bundle vouches for, judged by KEY, not by name or by fingerprint alone: the SHA-256 of each certificate's
 * public key (SPKI) against the incident's two withdrawn roots (`distrustedRoots`) and the seven withdrawn keys
 * (`withdrawnKeys`). A cross-sign or re-issue of a withdrawn key carries the same key and is caught; a relabelled name
 * line changes nothing (GHSA-66g2-c367-j933 was matching by names). → { held: [names], read, unreadable }.
 * A block that can't be read (TRUSTED, cut short, not a certificate) is counted, never skipped: the caller must not
 * call a file with any unreadable block clean.
 */
export function bundleHolds(text, inc) {
  const want = new Map([...(inc.distrustedRoots ?? []), ...(inc.withdrawnKeys ?? [])].map((k) => [String(k.spkiSha256).toLowerCase(), k.name]));
  if (!want.size) throw new Error(`${inc.id}: no withdrawn roots or keys to look for`);
  const held = new Set(); let read = 0, unreadable = 0;
  for (const block of pemBlocks(text)) {
    if (block.trusted || block.broken) { unreadable++; continue; }
    let spki;
    try { spki = createHash('sha256').update(new X509Certificate(block.text).publicKey.export({ type: 'spki', format: 'der' })).digest('hex'); } catch { unreadable++; continue; }
    read++;
    if (want.has(spki)) held.add(want.get(spki));
  }
  return { held: [...want.values()].filter((n, i, a) => held.has(n) && a.indexOf(n) === i), read, unreadable };
}

/**
 * Which of the incident's REVIEW-level keys (`reviewKeys`, 0.1.17) a CA file holds: an entry with a spkiSha256 is
 * matched by KEY, as bundleHolds matches, so a cross-sign or re-issue of the same key is caught; an entry without one
 * (the October code-signing CAs, whose certificates were not saved) by its certificates' SHA-256 fingerprints only.
 * → { held: [names, in the record's order], read, unreadable }, or null when the incident has no reviewKeys. Separate
 * from bundleHolds on purpose: what this finds is a REVIEW line, never EXPOSED, and never stands in for a test.
 */
export function reviewHolds(text, inc) {
  const keys = inc.reviewKeys ?? [];
  if (!keys.length) return null;
  const byKey = new Map(), byCert = new Map();
  for (const k of keys) {
    if (k.spkiSha256) byKey.set(String(k.spkiSha256).toLowerCase(), k.name);
    else for (const fp of k.certificates ?? []) byCert.set(hex(fp), k.name);
  }
  const held = new Set(); let read = 0, unreadable = 0;
  for (const block of pemBlocks(text)) {
    if (block.trusted || block.broken) { unreadable++; continue; }
    let x;
    try { x = new X509Certificate(block.text); } catch { unreadable++; continue; }
    let spki;
    try { spki = createHash('sha256').update(x.publicKey.export({ type: 'spki', format: 'der' })).digest('hex'); } catch { unreadable++; continue; }
    read++;
    if (byKey.has(spki)) held.add(byKey.get(spki));
    const fp = hex(x.fingerprint256);
    if (byCert.has(fp)) held.add(byCert.get(fp));
  }
  return { held: keys.map((k) => k.name).filter((n, i, a) => held.has(n) && a.indexOf(n) === i), read, unreadable };
}

// "A, B and C"
const and = (names) => names.join(', ').replace(/, ([^,]*)$/, ' and $1');

// What the held reviewKeys are, one sentence per group the record describes (reviewGroups), in the record's order:
// "X and Y: <the group's line>". A name whose group has no line is still named, never dropped.
function reviewSaid(inc, held) {
  const groups = inc.reviewGroups ?? [];
  const of = (n) => (inc.reviewKeys ?? []).find((k) => k.name === n)?.group;
  const out = groups.map((g) => ({ names: held.filter((n) => of(n) === g.id), line: g.line })).filter((g) => g.names.length).map((g) => `${and(g.names)}: ${g.line}`);
  const loose = held.filter((n) => !groups.some((g) => g.id === of(n)));
  if (loose.length) out.push(`${and(loose)}: listed in the incident record's reviewKeys.`);
  return out.join(' ');
}

/**
 * The REVIEW line for /etc/ssl/cert.pem itself when it holds one of the incident's reviewKeys (0.1.17): on a Mac
 * Apple's built-in curl, git, python3 and openssl read that file, and Apple says those tools don't check whether a
 * certificate has been revoked (support.apple.com/en-us/149555). Whatever the macOS version; the version chooses only what the line says to do. → a row, or null when the
 * file couldn't be read (appleNote says so), holds none of them, or the incident has none.
 */
export function certPemReviewRow(inc, version, certText, certFile = '/etc/ssl/cert.pem') {
  const f = inc.appleFix, rr = inc.rsaRevocation;
  if (!f || !rr || certText === null || certText === undefined) return null;
  const v = reviewHolds(certText, inc);
  if (!v || !v.held.length) return null;
  const state = appleFixState(version, f.releases);
  const g1 = (f.alsoRemoved ?? []).filter((r) => v.held.includes(r.name)).map((r) => r.name);
  const named = and(f.releases);
  const what = g1.length
    ? (state === 'fixed' ? ` Apple says macOS ${named} remove ${and(g1)} from this file (${f.source}), and this Mac runs ${version}: this is not the file Apple says the update installs. The update did not replace it, or an older copy was put back after it.`
      : state === 'before-fix' ? ` Apple says updating to macOS ${f.releases.find((r) => parts(r)[0] === parts(version)[0])} removes ${and(g1)} from this file (${f.source}).`
      : state === 'no-release' ? ` Apple removes ${and(g1)} from this file in macOS ${named} (${f.source}) and names no update for macOS ${parts(version)[0]}. Wardlatch's Mac fix removes only the October roots and keys, not ${g1.length === 1 ? 'this one' : 'these'}.`
      : ` Apple says macOS ${named} remove ${and(g1)} from this file (${f.source}).`)
    : '';
  return { kind: 'cert-pem', status: 'REVIEW', file: certFile, reviewHeld: v.held, reason: `${certFile}, the file macOS's built-in curl, git, python3 and openssl read, holds ${and(v.held)}. ${reviewSaid(inc, v.held)}${what} This is a line to review, not a finding of exposure. Wardlatch read it and changed nothing.` };
}

/**
 * The note printed once under the eMudhra trust check on a Mac: the macOS version and what Apple says of it, and
 * whether /etc/ssl/cert.pem still holds the three other roots Apple's update removes. Every clause names what it read.
 * `version` and `certText` are passed in (the caller reads them), so the wording is testable without a Mac.
 */
export function appleNote(inc, { version, certText, certFile = '/etc/ssl/cert.pem' }) {
  const f = inc.appleFix; if (!f) return [];
  const out = [];
  const state = appleFixState(version, f.releases);
  const named = f.releases.join(', ').replace(/, ([^,]*)$/, ' and $1');
  const said = `Apple says macOS ${named} (${f.date}) remove the withdrawn roots from ${certFile} (${f.source})`;
  if (state === 'fixed') out.push(`macOS ${version} (read from ${SYSTEM_VERSION_PLIST}): ${said}, and this is one of them or later. A version says what Apple shipped, not what is in the file now: the rows above are what this Mac's own tools did.`);
  else if (state === 'before-fix') out.push(`macOS ${version} (read from ${SYSTEM_VERSION_PLIST}): ${said}. This Mac doesn't have that update yet.`);
  else if (state === 'no-release') out.push(`macOS ${version} (read from ${SYSTEM_VERSION_PLIST}): ${said}. Apple names no update for macOS ${parts(version)[0]}: if this Mac can run macOS 15 or later, updating to 15.8.3 or later is Apple's fix, and if not, the Mac fix is.`);
  else if (version) out.push(`macOS ${version} (read from ${SYSTEM_VERSION_PLIST}) is not a release this can place against Apple's list, so this run can't say whether this Mac has Apple's update. ${said}.`);
  else out.push(`the macOS version could not be read from ${SYSTEM_VERSION_PLIST}, so this run can't say whether this Mac has Apple's update. ${said}.`);
  if (certText === null || certText === undefined) out.push(`${certFile} could not be read, so whether it holds the three other roots Apple's update removes was not checked.`);
  else {
    const r = rootsHeld(certText, f.alsoRemoved);
    if (r.held.length) {
      const one = r.held.length === 1;
      // 0.1.17: a root the incident also lists in reviewKeys (emSign Root CA - G1, above six RSA TLS CAs revoked on
      // 7 Nov 2026) no longer "changes no result": it has a REVIEW line of its own (certPemReviewRow)
      const review = (inc.reviewKeys ?? []).filter((k) => k.note && r.held.includes(k.name));
      const plain = r.held.filter((n) => !review.some((k) => k.name === n));
      const p1 = plain.length === 1;
      const rest = !review.length ? ` Apple did not say ${one ? 'its key was' : 'their keys were'} compromised, so ${one ? 'it changes' : 'they change'} no result here.`
        : review.map((k) => ` ${k.name} is ${k.note}: see the REVIEW line for ${certFile}.`).join('')
          + (plain.length ? ` For ${and(plain)}, Apple did not say ${p1 ? 'its key was' : 'their keys were'} compromised, so ${p1 ? 'it changes' : 'they change'} no result here.` : '');
      out.push(`${certFile} holds ${r.held.join(', ')}: Apple's update removes ${one ? 'this root' : 'these roots'} as well.${rest}`
        + (state === 'fixed' ? ` On this release Apple says ${one ? 'it is' : 'they are'} gone from the file, so this file is not what Apple says the update installs: the update did not replace it (we measured one Mac on 10 Nov 2026 whose update from 27.2 to 27.2.1 replaced a hand-changed file with Apple's; other Macs and releases weren't measured), or an older copy was put back after it, such as a backup (Apple says not to restore a backup made before the update).` : ''));
    }
    if (!r.read) out.push(`no certificate in ${certFile} could be read here${r.unreadable ? ` (${r.unreadable} block${r.unreadable === 1 ? '' : 's'} could not be)` : ''}, so whether it holds the three other roots Apple's update removes was not checked.`);
    else if (r.unreadable) out.push(`${r.unreadable} certificate${r.unreadable === 1 ? '' : 's'} in ${certFile} could not be read, so whether ${r.unreadable === 1 ? 'it is' : 'they are'} among the three other roots Apple's update removes was not checked (${r.read} read).`);
  }
  return out;
}

/**
 * macOS's own copy of a library Apple fixed in an update (the Brotli incident's `appleSystem`: Apple's security notes
 * of 9 Nov 2026 list CVE-2026-111497 under "brotli" for macOS 27.2.1, 26.7.3 and 15.8.3). That copy is inside the
 * system, not a file Wardlatch can read as one, so the macOS version and Apple's own notes are all there is, and the
 * row says exactly that. `version` is read by the caller from SystemVersion.plist. → one row:
 *   at or past the release Apple names for this macOS → SAFE, its receipt the file the version was read from
 *   a macOS Apple names, before that release        → EXPOSED, fix: update macOS
 *   macOS 14 or older                               → UNKNOWN (Apple names no update; its notes don't say it is unaffected)
 *   no version, or one this can't place             → UNKNOWN
 */
export function appleSystemRow(inc, version) {
  const a = inc.appleSystem;
  if (!a) return null;
  const state = appleFixState(version, a.releases);
  const named = a.releases.join(', ').replace(/, ([^,]*)$/, ' and $1');
  const said = `Apple's security notes of ${a.date} list ${a.cve} under "${a.component}" for macOS ${named} (${a.sources.join(', ')})`;
  const base = { what: 'macOS', label: a.label, version: version || '', file: SYSTEM_VERSION_PLIST };
  // the receipt is the file the version came from, declared with saw(): this row reads no bytes of its own (the caller
  // reads the version, and Apple's copy is inside the system), so SYSTEM_VERSION_PLIST is the provenance of what it was
  // handed, not a file this check opened. As an observation it holds off a Mac too, where the path is not there to open
  // (the row is only ever made on a Mac in production, but the pure logic is tested on any platform).
  if (state === 'fixed') {
    // a major version newer than every release named is not "one of them or later": those are other lines. It says why
    // it has the fix in the source's own terms (`newerMajor`, e.g. Apple: 26.6.2's fixes shipped first in the 27 beta),
    // or that it is newer than every line named
    const major = parts(version)[0];
    const own = a.releases.some((r) => parts(r)[0] === major);
    const why = own ? 'and this is that release or later' : a.newerMajor ? `and this is macOS ${major}: ${a.newerMajor}` : `and this is macOS ${major}, newer than every macOS that list names`;
    return safe([saw(SYSTEM_VERSION_PLIST)], { ...base, reason: `macOS ${version}, read from ${SYSTEM_VERSION_PLIST}: ${said}, ${why}. ${a.basis ?? "Apple's copy is inside the system and is not read here: this rests on the version and Apple's notes"}` });
  }
  if (state === 'before-fix') {
    const want = a.releases.find((r) => parts(r)[0] === parts(version)[0]);
    return { ...base, status: 'EXPOSED', reason: `macOS ${version}, read from ${SYSTEM_VERSION_PLIST}: ${said}, and this Mac doesn't have that update yet`, fix: a.fix.replaceAll('{release}', want) };
  }
  if (state === 'no-release') return { ...base, status: 'UNKNOWN', reason: `macOS ${version}, read from ${SYSTEM_VERSION_PLIST}: ${said}, and none for macOS ${parts(version)[0]}. Apple's notes don't say whether this release is affected` };
  if (/\(beta build /.test(String(version))) return { ...base, status: 'UNKNOWN', reason: `macOS ${version}, read from ${SYSTEM_VERSION_PLIST}, is a beta: ${said}, and Apple's notes don't say whether a beta carries the fix` };
  return { ...base, status: 'UNKNOWN', reason: version ? `macOS ${version}, read from ${SYSTEM_VERSION_PLIST}, is not a release this can place: ${said}` : `the macOS version could not be read from ${SYSTEM_VERSION_PLIST}, so whether this Mac has Apple's fix is not known: ${said}` };
}

/**
 * An Apple flaw in macOS itself, named by its CVE (type apple-cve: apple-audio-2026-08, CVE-2026-65339), judged on the
 * version and build read from SystemVersion.plist against the releases Apple's notes list the fix in (`appleSystem`,
 * as appleSystemRow reads it). Stricter than the Brotli row about the build: a build that could not be read is
 * UNKNOWN, never SAFE, since a beta carries the next release's number. `os`: process.platform; off a Mac there is
 * no macOS, and the row says what is not checked (`notMac`: iPhones and iPads). → one row:
 *   at or past the release Apple names for this line, or a newer major version  → SAFE
 *   a line Apple names, below that release                                     → EXPOSED
 *   macOS older than every line named, a beta, an unread build, any other shape → UNKNOWN
 */
export function appleCveRow(inc, { version = '', build = '' } = {}, os = process.platform) {
  if (!inc.appleSystem) return null;
  if (os !== 'darwin') return safe([saw(`this system is ${os}, not macOS`)], { what: 'macOS', label: inc.appleSystem.label, version: '', file: SYSTEM_VERSION_PLIST, reason: `${inc.notMac ?? 'not a Mac: there is no macOS to check'} (${os})` });
  if (version && /^\d+(\.\d+){0,3}$/.test(version) && !build) {
    return { what: 'macOS', label: inc.appleSystem.label, version, file: SYSTEM_VERSION_PLIST, status: 'UNKNOWN', reason: `macOS ${version}, read from ${SYSTEM_VERSION_PLIST}, but its build could not be read from the same file, so whether this is a release or a beta is not known, and a beta carries the next release's number` };
  }
  return appleSystemRow(inc, appleVersionLabel({ version, build }));
}

/**
 * The copies of cert.pem left in /etc/ssl (W6, W7; measured on one Mac on 10 Nov 2026: the update to 27.2.1 replaced
 * cert.pem and left cert.pem.bak and the Mac fix's own cert.pem.wardlatch-<date>.bak, both holding all five eMudhra
 * roots). On a release Apple names, each one that holds a withdrawn root or key is a REVIEW row: it is the file Apple
 * says not to put back. Read, never changed. One that can't be read is a REVIEW row too, never passed over. `backups`:
 * [{ file, text }] (text null when it couldn't be read). Before Apple's release nothing is said: they are the undo.
 */
export function backupRows(inc, version, backups) {
  const f = inc.appleFix;
  if (!f || appleFixState(version, f.releases) !== 'fixed') return [];
  const dont = `Don't restore it, even if a program stops connecting after the update: Apple says not to restore a backup made before the update, and to delete it once you have updated (${f.source}). Programs that read /etc/ssl/cert.pem themselves (the Pythons uv installs among them, measured on one Mac) would trust the withdrawn roots again if it were put back. Wardlatch read it and changed nothing.`;
  const rows = [];
  for (const b of backups) {
    const ours = /^cert\.pem\.wardlatch-\d{8}-\d{6}\.bak$/.test(b.file.split('/').pop()) ? " (the Mac fix's own backup)" : '';
    if (b.text === null || b.text === undefined) { rows.push({ kind: 'backup', status: 'REVIEW', file: b.file, reason: `${b.file}${ours} could not be read here, so whether it holds the withdrawn roots was not checked. If it is a copy of cert.pem from before the update: ${dont}` }); continue; }
    const r = bundleHolds(b.text, inc);
    if (r.held.length) rows.push({ kind: 'backup', status: 'REVIEW', file: b.file, heldRoots: r.held, reason: `${b.file}${ours} is a copy of cert.pem that still holds ${r.held.join(' and ')} (by key). ${dont}` });
    else if (r.unreadable) rows.push({ kind: 'backup', status: 'REVIEW', file: b.file, reason: `${b.file}${ours}: ${r.unreadable} of ${r.read + r.unreadable} certificate${r.read + r.unreadable === 1 ? '' : 's'} could not be read here, so whether it holds the withdrawn roots was not checked. If it is a copy of cert.pem from before the update: ${dont}` });
    else {
      // 0.1.17: a copy with none of the October roots or keys can still hold emSign Root CA - G1, as the Mac fix's own
      // cleaned file does (measured: macos-27.2-handfixed-cert.pem); up to 0.1.16 it gave no line at all
      const v = reviewHolds(b.text, inc);
      const g1 = v?.held.length ? (f.alsoRemoved ?? []).filter((x) => v.held.includes(x.name)).map((x) => x.name) : [];
      if (v?.held.length) rows.push({ kind: 'backup', status: 'REVIEW', file: b.file, reviewHeld: v.held, reason: `${b.file}${ours} is a copy of cert.pem that holds none of the October withdrawn roots or keys, but holds ${and(v.held)}. ${reviewSaid(inc, v.held)} ${g1.length ? `Apple's update removes ${and(g1)} from cert.pem (${f.source}), so don't restore this copy over it` : "Don't restore this copy over cert.pem"}: programs that read /etc/ssl/cert.pem themselves would trust ${v.held.length === 1 ? 'it' : 'them'} again. Wardlatch read it and changed nothing.` });
    }
  }
  return rows;
}

/**
 * When the trust check may read a file in place of the forced-roots control (lib/probe.mjs fileVerdict): on a Mac
 * running a release Apple names (27.2.1, 26.7.3, 15.8.3 or later), for the built-in curl or python3 (the file is
 * /etc/ssl/cert.pem) or the built-in curl testing a named bundle (certifi's, REQUESTS_CA_BUNDLE's: that file).
 * → { fileCheck } to use, { skipped: reason } when the tool could be reading another file than the one named, or {}.
 * Settings that point the tool elsewhere (SSL_CERT_FILE, SSL_CERT_DIR, a .curlrc) keep the row UNKNOWN, with why.
 */
/** The shell start-up files that can set a variable for the person's own programs: bash's, zsh's and sh's, in the home
 *  folder (or ZDOTDIR) and in /etc. */
export const shellStartupFiles = (home, env = {}) => [...new Set([
  ...(home ? ['.zshenv', '.zprofile', '.zshrc', '.zlogin', '.bash_profile', '.bash_login', '.profile', '.bashrc'].map((f) => `${home}/${f}`) : []),
  ...(env.ZDOTDIR ? ['.zshenv', '.zprofile', '.zshrc', '.zlogin'].map((f) => `${env.ZDOTDIR}/${f}`) : []),
  '/etc/zshenv', '/etc/zprofile', '/etc/zshrc', '/etc/profile', '/etc/bashrc',
])];

export function appleFileCheck(inc, rt, { os, macos = '', env = {}, home = '', exists = () => false, certsDir = 0, read = (p) => readText(p, 1024 * 1024) } = {}) {
  if (os !== 'darwin' || !inc.appleFix || appleFixState(macos, inc.appleFix.releases) !== 'fixed') return {};
  if (!['/usr/bin/curl', '/usr/bin/python3'].includes(rt.bin)) return {};
  const args = rt.args ?? [];
  if (rt.bin === '/usr/bin/curl' && args.length === 2 && args[0] === '--cacert' && args[1]) return { fileCheck: { file: args[1], kind: 'bundle', inc, macos } };
  if (args.length || rt.env) return {};
  // set at all, even empty (an empty SSL_CERT_FILE makes LibreSSL load no file); CURL_CA_BUNDLE moves curl (review 1)
  const names = ['SSL_CERT_FILE', 'SSL_CERT_DIR', ...(rt.bin === '/usr/bin/curl' ? ['CURL_CA_BUNDLE'] : [])];
  const set = names.filter((k) => env[k] !== undefined);
  if (set.length) return { skipped: `${set.join(set.length > 2 ? ', ' : ' and ')} ${set.length === 1 ? 'is' : 'are'} set, so this tool may read another file than /etc/ssl/cert.pem, and the file was not read in place of the control` };
  // The same settings made in a shell start-up file (the attack branch of 16 Nov 2026, A5): the person's own shell gives
  // them to this tool, while a run under sudo, cron, launchd or CI starts without them, and up to this fix the file was
  // then read in place of the control and the row read SAFE while their curl trusted another bundle. A file that names
  // one of them anywhere keeps the row UNKNOWN; it is only ever read, never run.
  const named = shellStartupFiles(home, env).filter((p) => { const t = read(p); return t && names.some((k) => new RegExp(`\\b${k}\\b`).test(t)); });
  if (named.length) return { skipped: `${named.join(', ')} ${named.length === 1 ? 'names' : 'name'} one of ${names.join(', ')} (a shell start-up file can set them for your own programs, and this run did not start with them), so this tool may read another file than /etc/ssl/cert.pem, and the file was not read in place of the control` };
  if (rt.bin === '/usr/bin/curl') {
    const rcs = [...new Set([env.CURL_HOME && `${env.CURL_HOME}/.curlrc`, env.XDG_CONFIG_HOME && `${env.XDG_CONFIG_HOME}/.curlrc`, home && `${home}/.curlrc`].filter(Boolean))].filter((p) => exists(p));
    if (rcs.length) return { skipped: `${rcs.join(', ')} can point curl at another file than /etc/ssl/cert.pem, so the file was not read in place of the control` };
  }
  // Apple's python3 also reads the folder /etc/ssl/certs (its capath): the file stands in only when that folder holds
  // nothing (review 1); `certsDir` is how many entries it has, -1 when it can't be listed
  if (rt.bin === '/usr/bin/python3' && certsDir !== 0) return { skipped: `/etc/ssl/certs ${certsDir < 0 ? 'could not be listed' : `holds ${certsDir} file${certsDir === 1 ? '' : 's'}`}, and python3 reads that folder as well as /etc/ssl/cert.pem, so the file was not read in place of the control` };
  return { fileCheck: { file: '/etc/ssl/cert.pem', kind: 'system', inc, macos } };
}

/**
 * A line for an UNKNOWN row of the built-in curl or python3 on a release Apple says blocks the 12 certificates in its
 * command-line tools: that block can make the forced-roots control fail too, which nobody here has measured. It changes
 * no status; it says why the row may be UNKNOWN on an updated Mac. '' when it doesn't apply.
 */
export function appleUnknownNote(inc, rt, row, { os, macos = '' } = {}) {
  if (os !== 'darwin' || row?.status !== 'UNKNOWN' || !inc.appleFix || !/^positive control failed/.test(row.reason ?? '') || !/a certificate error/.test(row.reason ?? '')) return '';
  if (!['/usr/bin/curl', '/usr/bin/python3'].includes(rt.bin) || rt.args?.length || rt.env) return '';
  if (appleFixState(macos, inc.appleFix.releases) !== 'fixed') return '';
  return `on macOS ${macos} Apple says the built-in command-line tools themselves stop accepting the 12 compromised certificates (${inc.appleFix.source}), and that makes this control fail too (measured on one Mac updated to 27.2.1, 10 Nov 2026). The file this tool reads was not read in its place here, so this row says only that this tool could not be tested this way.`;
}

/**
 * 0.1.18 (macos-2026-11): this Mac's macOS against Apple's latest security release for its line and the fixes for the
 * flaws CISA lists as exploited. `inc.macosLines`: one entry per major version Apple still names, { major, name, latest,
 * latestDate, kev: [{ cve, fixed }], frozen? }. From the version read in SystemVersion.plist (no program is run):
 *   EXPOSED  below the fix for a CVE in the line's `kev` (each is in CISA's catalog, test/kev.test.mjs);
 *   REVIEW   past those fixes but below the line's latest security release; any version of a `frozen` line (Apple has
 *            stopped shipping it: Sonoma, whose last update was 14.8.9 on 6 Aug 2026), which is not EXPOSED, since Apple
 *            does not say the line is affected by what it fixed elsewhere; any line older than every one named (13 and
 *            before), for the same reason;
 *   SAFE     at or past the line's latest release, or a major version newer than every one named, and only while the
 *            list of releases is no more than STALE_AFTER_DAYS old (lib/clock.mjs); after that, REVIEW;
 *   UNKNOWN  no version read, or one that was never a macOS release (16 to 25).
 * `os`: process.platform. Off a Mac there is nothing to read: a SAFE that says so.
 * `build`: ProductBuildVersion from the same file. A would-be SAFE on a beta build (one ending in a lowercase letter)
 * is REVIEW, and so is one whose build could not be read (an independent review's B2: 27.3 beta 1 read SAFE). A beta
 * below a KEV fix is EXPOSED, as any release would be.
 * `today` (fix/no-stale-safe, 16 Nov 2026): { now, from } from lib/clock.mjs effectiveNow. A SAFE here means "at the
 * newest release in `macosLines`", which is only true while that list is current: once `inc.latestListed` (the day
 * Apple's index was read) is more than STALE_AFTER_DAYS old, or can't be placed, the would-be SAFE is REVIEW and says
 * why. Only the SAFE changes: EXPOSED (below a KEV fix) and every REVIEW stay what they were.
 * → { status, version, file, reason, fix? }
 */
export function macosUpdateRow(inc, version, os = process.platform, build, { today = effectiveNow() } = {}) {
  const file = SYSTEM_VERSION_PLIST;
  if (os !== 'darwin') return safe([saw(`this system is ${os}, not macOS`)], { file, version: '', reason: `not a Mac (${os}): there is no macOS to check` });
  const v = String(version ?? '');
  const base = { file, version: v };
  if (!/^\d+(\.\d+){0,3}$/.test(v)) return { ...base, status: 'UNKNOWN', reason: `the macOS version could not be read from ${file}, so it was not compared with Apple's security releases` };
  const lines = inc.macosLines;
  const major = parts(v)[0];
  const line = lines.find((l) => l.major === major);
  const majors = lines.map((l) => l.major);
  const b = String(build ?? '');
  const from = `macOS ${v}${b ? ` (build ${b})` : ''}, read from ${file}`;
  // a SAFE stands only on a release build (allow-listed, R1): a beta, a build of another shape, or one that couldn't be
  // read, is REVIEW with its own reason
  const notRelease = () => (isBetaBuild(b)
    ? { ...base, build: b, status: 'REVIEW', reason: `${from}: a beta. Apple's security notes cover its releases, and whether this beta carries the fixes of ${line ? line.latest : 'its latest releases'} is not stated`, fix: inc.fixBeta }
    : { ...base, build: b, status: 'REVIEW', reason: `${from}: a build that is not in the form Apple gives a release (digits, a capital letter, digits), so whether this is a release is not known`, fix: inc.fixBeta });
  const sure = (reason) => {
    if (b && !isReleaseBuild(b)) return notRelease();
    if (!b) return { ...base, status: 'REVIEW', reason: `${from}: its build could not be read from the same file, so whether this is a release or a beta is not known, and a beta carries the next release's number`, fix: inc.fixBeta };
    const stale = staleList(inc.latestListed, today, { what: 'list of Apple releases', check: 'check Software Update' });
    if (stale) return { ...base, build: b, status: 'REVIEW', stale: true, reason: `${reason}; but ${stale.reason}`, fix: inc.fixStale };
    // 9 Dec 2026 (owner): "at Apple's latest release" is not "no known flaw"; the SAFE line says which it is
    return safe([saw(file), saw(`version ${v}`), saw(`build ${b}`)], { ...base, build: b, reason: inc.safeNote ? `${reason}. ${inc.safeNote}` : reason });
  };
  if (!line) {
    if (major > Math.max(...majors)) return sure(`${from}: newer than every release this check names (${lines.map((l) => l.latest).join(', ')})`);
    if (major < Math.min(...majors)) return { ...base, status: 'REVIEW', reason: `${from}: ${inc.olderNote}`, fix: inc.olderFix };
    return { ...base, status: 'UNKNOWN', reason: `${from}, is not a macOS release this check can place` };
  }
  const missing = line.kev.filter((k) => compare(v, k.fixed) < 0);
  if (missing.length) {
    const want = missing.map((k) => k.fixed).sort((a, b) => compare(b, a))[0];
    const which = missing.map((k) => `${k.cve} (fixed in ${k.fixed})`).join(' and ');
    return { ...base, status: 'EXPOSED', reason: `${from}: lacks Apple's fix for ${which}, which CISA lists as exploited`, fix: line.frozen ? inc.fixFrozen.replaceAll('{release}', line.latest) : inc.fix.replaceAll('{release}', line.latest).replaceAll('{needed}', want) };
  }
  if (line.frozen) return { ...base, status: 'REVIEW', reason: `${from}: ${line.frozen}`, fix: inc.fixFrozen.replaceAll('{release}', line.latest) };
  // a beta past the KEV fixes' numbers is not known to have them either (the re-review's R2): its own REVIEW wording
  if (compare(v, line.latest) < 0 && b && !isReleaseBuild(b)) return notRelease();
  if (compare(v, line.latest) < 0) {
    // D1 (owner, 9 Dec 2026): the verdict stays REVIEW (none of these is in CISA's catalog), and the line names the flaws
    // Apple fixed in the releases this Mac lacks; --json carries every one (`fixedLater`), the text the first twelve
    const later = (line.fixes ?? []).filter((f) => compare(v, f.fixed) < 0);
    const SHOWN = 12;
    const named = later.length
      ? `. Apple's releases after it fix ${later.length} flaw${later.length === 1 ? '' : 's'} CISA does not list as exploited: ${later.slice(0, SHOWN).map((f) => `${f.cve} (${f.component}, ${f.fixed})`).join(', ')}${later.length > SHOWN ? `, and ${later.length - SHOWN} more (all in --json)` : ''}`
      : '';
    return { ...base, status: 'REVIEW', reason: `${from}: has the fixes for the flaws CISA lists as exploited, but not ${line.latest}, Apple's latest security release for ${line.name} (${line.latestDate}): ${line.latestSays}${named}`, fix: inc.fix.replaceAll('{release}', line.latest).replaceAll('{needed}', line.latest), ...(later.length ? { fixedLater: later.map((f) => ({ cve: f.cve, fixed: f.fixed, component: f.component })) } : {}) };
  }
  return sure(`${from}: at or past ${line.latest}, Apple's latest security release for ${line.name} (${line.latestDate})`);
}
