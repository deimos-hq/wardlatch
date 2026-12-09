// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The Linux coverage (plan phase 1, owner's choice L1 of 9 Dec 2026): Ubuntu's records as a coverage source, the
// linux-kernel and ubuntu-packages incidents, and the checks that read them (lib/ubuntu.mjs). Every verdict here is
// tested with a control that turns it, so a check that always says one thing fails.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';
import { debCompare, debParse, versionSignature, nameFits, packagesFor, parseOsRelease, ubuntuSeries, dpkgInstalled, stateAt, indices, checkLinuxKernel, checkUbuntuPackages, MAX_DATA_AGE_DAYS } from '../lib/ubuntu.mjs';
import { eachEntry } from '../scripts/coverage/zip.mjs';
import { scopeOf, bits } from '../scripts/coverage/ubuntu.mjs';
import { check, items, incomplete } from '../scripts/coverage/check.mjs';
import { plan, ubuntuOnly } from '../scripts/coverage/gap-issues.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const kernel = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'linux-kernel.json'), 'utf8'));
const packages = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'ubuntu-packages.json'), 'utf8'));
const NOW = Date.parse(kernel.ubuntu.read);

test('debCompare orders versions as dpkg does (deb-version(7))', () => {
  const lt = [
    ['1.0~rc1', '1.0'], ['1.0', '1.0+b1'], ['1.0', '1.0.1'], ['2.0', '1:0.1'], ['1.0-1', '1.0-1ubuntu1'], ['1.0-1ubuntu1', '1.0-2'],
    ['6.8.0-45.45', '6.8.0-51.52'], ['6.8.0-99.99', '6.8.0-100.100'], ['6.8.0-45.45~22.04.1', '6.8.0-45.45'], ['1.0~~', '1.0~'],
    ['3.0.2-0ubuntu1.25', '3.0.2-0ubuntu1.30'], ['1.0a', '1.0+'], ['1.2-3-4', '1.2-3-5'],
  ];
  for (const [a, b] of lt) {
    assert.ok(debCompare(a, b) < 0, `${a} < ${b}`);
    assert.ok(debCompare(b, a) > 0, `${b} > ${a}`);
  }
  for (const v of ['1.0', '1:2.3-4', '6.8.0-45.45']) assert.equal(debCompare(v, v), 0);
  assert.equal(debCompare('1.00', '1.0'), 0, 'leading zeros are numbers');
  assert.deepEqual(debParse('1.2-3-4'), { epoch: 0, upstream: '1.2-3', revision: '4' }, 'the revision is after the last hyphen');
  assert.throws(() => debCompare('not a version', '1.0'), /not a Debian version/, 'never a guess');
});

test('the running kernel is read from /proc/version_signature, and its package found by flavour and version', () => {
  assert.deepEqual(versionSignature('Ubuntu 6.8.0-45.45-generic 6.8.12\n'), { version: '6.8.0-45.45', flavour: 'generic' });
  assert.deepEqual(versionSignature('Ubuntu 6.8.0-1015.16~22.04.1-aws 6.8.12'), { version: '6.8.0-1015.16~22.04.1', flavour: 'aws' });
  assert.equal(versionSignature('Linux version 6.8.0'), null);
  assert.ok(nameFits('linux', 'generic') && nameFits('linux-hwe-6.8', 'generic-64k') && nameFits('linux-aws-6.8', 'aws') && nameFits('linux-oem-6.17', 'oem'));
  assert.ok(!nameFits('linux-aws', 'generic') && !nameFits('linux', 'aws') && !nameFits('linux-azure-fde', 'azure'), 'a flavour never takes another flavour\'s package');
  const noble = kernel.series['24.04'].packages;
  assert.deepEqual(packagesFor(noble, '6.8.0-149.149', 'generic', 'x64'), ['linux']);
  assert.deepEqual(packagesFor(noble, '6.8.0-999.999', 'generic', 'x64'), ['linux'], 'a version newer than the data is placed by its line');
  assert.deepEqual(packagesFor(noble, '9.9.0-1.1', 'generic', 'x64'), [], 'a line the data does not have matches nothing');
});

test('os-release: Ubuntu by VERSION_ID, a release built on it by UBUNTU_CODENAME, anything else not', () => {
  assert.equal(ubuntuSeries(parseOsRelease('ID=ubuntu\nVERSION_ID="24.04"\n'), kernel).series, '24.04');
  assert.equal(ubuntuSeries(parseOsRelease('ID=linuxmint\nID_LIKE="ubuntu debian"\nUBUNTU_CODENAME=noble\n'), kernel).series, '24.04');
  assert.equal(ubuntuSeries(parseOsRelease('ID=fedora\nVERSION_ID=41\n'), kernel), null);
  assert.equal(ubuntuSeries(parseOsRelease('ID=ubuntu\nVERSION_ID="14.04"\n'), kernel).data, null);
});

// a machine made of files: what lib/ubuntu.mjs reads, and nothing else
const machine = (files) => (p) => (p in files ? files[p] : null);
const noble = (sig, extra = {}) => machine({ '/etc/os-release': 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.3 LTS"\n', '/proc/version_signature': sig, ...extra });

test('linux-kernel: below a fix is EXPOSED, names the version, the exploited flaws first', () => {
  const r = checkLinuxKernel(kernel, { platform: 'linux', arch: 'x64', read: noble('Ubuntu 6.8.0-145.145-generic 6.8.12'), now: NOW });
  assert.equal(r.status, 'EXPOSED');
  assert.match(r.reason, /below 6\.8\.0-151\.151/);
  assert.match(r.fix, /6\.8\.0-151\.151 or later/);
  // control: the same machine at the newest version the data holds is not EXPOSED
  assert.notEqual(checkLinuxKernel(kernel, { platform: 'linux', arch: 'x64', read: noble('Ubuntu 6.8.0-155.155-generic 6.8.12'), now: NOW }).status, 'EXPOSED');
});

test('linux-kernel: a fixed kernel installed but not running says to restart', () => {
  const status = 'Package: linux-image-6.8.0-155-generic\nStatus: install ok installed\nVersion: 6.8.0-155.155\n\nPackage: linux-image-6.8.0-145-generic\nStatus: install ok installed\nVersion: 6.8.0-145.145\n';
  const r = checkLinuxKernel(kernel, { platform: 'linux', arch: 'x64', read: noble('Ubuntu 6.8.0-145.145-generic 6.8.12', { '/var/lib/dpkg/status': status }), now: NOW });
  assert.equal(r.status, 'EXPOSED', 'still EXPOSED: the old kernel is the one running');
  assert.match(r.reason, /installed but not running: restart/);
  const without = checkLinuxKernel(kernel, { platform: 'linux', arch: 'x64', read: noble('Ubuntu 6.8.0-145.145-generic 6.8.12'), now: NOW });
  assert.doesNotMatch(without.reason, /restart to run it/, 'control: no newer image, no restart line');
});

test('linux-kernel: every fix in, but flaws Ubuntu lists with no fix yet, is REVIEW, never SAFE', () => {
  const r = checkLinuxKernel(kernel, { platform: 'linux', arch: 'x64', read: noble('Ubuntu 6.8.0-155.155-generic 6.8.12'), now: NOW });
  assert.equal(r.status, 'REVIEW');
  assert.match(r.reason, /not yet fixed for linux/);
});

// a one-release, one-package incident, to reach SAFE and the data-age rule
const tiny = (unfixed = []) => ({ ...kernel, cves: ['CVE-2026-0001', 'CVE-2026-0002'], kev: undefined, series: { '24.04': { codename: 'noble', packages: { linux: { versions: { '6.8.0-': ['10.10', '20.20'] }, fixed: [['6.8.0-20.20', bits([0, 1], 2)]], unfixed: bits(unfixed, 2) } } } } });

test('linux-kernel: SAFE only at or past every fix with nothing listed unfixed, and only while the data is fresh', () => {
  const at = noble('Ubuntu 6.8.0-20.20-generic 6.8.0');
  const ok = checkLinuxKernel(tiny(), { platform: 'linux', arch: 'x64', read: at, now: NOW });
  assert.equal(ok.status, 'SAFE');
  assert.ok(ok.searched.length >= 2, 'with a receipt');
  assert.equal(checkLinuxKernel(tiny(), { platform: 'linux', arch: 'x64', read: noble('Ubuntu 6.8.0-10.10-generic 6.8.0'), now: NOW }).status, 'EXPOSED', 'control: one version lower');
  assert.equal(checkLinuxKernel(tiny([1]), { platform: 'linux', arch: 'x64', read: at, now: NOW }).status, 'REVIEW', 'control: one flaw listed unfixed');
  const old = checkLinuxKernel(tiny(), { platform: 'linux', arch: 'x64', read: at, now: NOW + (MAX_DATA_AGE_DAYS + 1) * 86400000 });
  assert.equal(old.status, 'REVIEW', 'old data cannot say SAFE');
});

test('linux-kernel: exploited flaws are named first in the reason', () => {
  const inc = { ...tiny(), kev: [{ cve: 'CVE-2026-0002', vendorProject: 'Linux', product: 'Kernel', dateAdded: '2026-09-01', dueDate: '2026-09-22' }] };
  const r = checkLinuxKernel(inc, { platform: 'linux', arch: 'x64', read: noble('Ubuntu 6.8.0-10.10-generic 6.8.0'), now: NOW });
  assert.match(r.reason, /CISA's catalog of exploited flaws \(CVE-2026-0002\): CVE-2026-0002, CVE-2026-0001$/);
});

test('linux-kernel: a version two packages could have built is UNKNOWN, not a guess between them', () => {
  const both = tiny();
  both.series['24.04'].packages['linux-hwe-6.8'] = structuredClone(both.series['24.04'].packages.linux);
  both.series['24.04'].packages['linux-hwe-6.8'].fixed = [];
  const r = checkLinuxKernel(both, { platform: 'linux', arch: 'x64', read: noble('Ubuntu 6.8.0-20.20-generic 6.8.0'), now: NOW });
  assert.equal(r.status, 'UNKNOWN');
  assert.match(r.reason, /more than one .*linux, linux-hwe-6\.8/);
});

test('linux-kernel: what it cannot place is UNKNOWN, never SAFE', () => {
  const opts = (read) => ({ platform: 'linux', arch: 'x64', read, now: NOW });
  assert.equal(checkLinuxKernel(kernel, opts(machine({ '/etc/os-release': 'ID=fedora\n' }))).status, 'UNKNOWN', 'another distribution');
  assert.equal(checkLinuxKernel(kernel, opts(machine({ '/etc/os-release': 'ID=ubuntu\nVERSION_ID="24.04"\n' }))).status, 'UNKNOWN', 'a kernel Ubuntu did not build');
  assert.equal(checkLinuxKernel(kernel, opts(noble('Ubuntu 6.8.0-145.145-weird 6.8.12'))).status, 'UNKNOWN', 'a flavour no package builds');
  assert.equal(checkLinuxKernel(kernel, opts(noble('garbage'))).status, 'UNKNOWN');
  assert.equal(checkLinuxKernel(kernel, opts(machine({}))).status, 'UNKNOWN', 'no os-release');
  assert.equal(checkLinuxKernel(kernel, { platform: 'darwin' }).status, 'SAFE', 'not Linux');
  assert.equal(checkLinuxKernel(kernel, { platform: 'win32' }).status, 'UNKNOWN');
});

test('never a false SAFE: at any version below any published fix, the kernel check is EXPOSED', () => {
  const p = kernel.series['24.04'].packages.linux;
  for (const [fixed] of p.fixed) {
    const [abi] = fixed.split('-')[1].split('.');
    const below = `6.8.0-${Number(abi) - 1}.${Number(abi) - 1}`;
    assert.equal(checkLinuxKernel(kernel, { platform: 'linux', arch: 'x64', read: noble(`Ubuntu ${below}-generic 6.8.12`), now: NOW }).status, 'EXPOSED', `${below} < ${fixed}`);
  }
});

test('ubuntu-packages: an installed package below Ubuntu\'s fix is EXPOSED, read by its source version', () => {
  const status = (v) => `Package: libssl3t64\nStatus: install ok installed\nSource: openssl (${v})\nVersion: ${v}\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2.21-2ubuntu4\n`;
  const read = (v) => noble('', { '/var/lib/dpkg/status': status(v) });
  const low = checkUbuntuPackages(packages, { platform: 'linux', read: read('3.0.13-0ubuntu3.11'), now: NOW });
  assert.equal(low.status, 'EXPOSED');
  assert.match(low.reason, /openssl 3\.0\.13-0ubuntu3\.11 is below 3\.0\.13-0ubuntu3\.16/);
  assert.equal(checkUbuntuPackages(packages, { platform: 'linux', read: read('3.0.13-0ubuntu3.16'), now: NOW }).status, 'SAFE', 'control: at the fix');
  assert.equal(checkUbuntuPackages(packages, { platform: 'linux', read: noble('', { '/var/lib/dpkg/status': 'Package: bash\nStatus: install ok installed\nVersion: 5\n' }), now: NOW }).status, 'SAFE', 'nothing in scope installed');
  assert.equal(checkUbuntuPackages(packages, { platform: 'linux', read: noble(''), now: NOW }).status, 'UNKNOWN', 'no dpkg database');
  assert.deepEqual(dpkgInstalled('Package: a\nStatus: deinstall ok config-files\nVersion: 1\n'), [], 'a removed package is not installed');
});

test('the data names every CVE it holds a fix or an open flaw for, and nothing else', () => {
  for (const inc of [kernel, packages]) {
    const used = new Set();
    for (const s of Object.values(inc.series)) for (const p of Object.values(s.packages)) {
      for (const [v, b] of p.fixed) { assert.ok(debParse(v), `${inc.id}: ${v}`); indices(b).forEach((i) => used.add(i)); }
      indices(p.unfixed).forEach((i) => used.add(i));
    }
    assert.ok([...used].every((i) => i < inc.cves.length), `${inc.id}: an index past the list`);
    assert.ok(inc.cves.every((c) => /^CVE-\d{4}-\d{4,}$/.test(c)), `${inc.id}: every entry is a CVE number`);
  }
  const s = stateAt(kernel.series['24.04'].packages.linux, '6.8.0-155.155');
  assert.equal(s.missing.length, 0);
  assert.ok(s.unfixed.length > 0);
});

// --- the coverage source ------------------------------------------------------------------------------------------
test('scope: a kernel or desktop record, high or critical or in CISA\'s catalog, published in the window; notices are not items', () => {
  const rec = (o) => ({ id: 'UBUNTU-CVE-2026-1', upstream: ['CVE-2026-1000'], published: '2026-10-01T00:00:00Z', severity: [{ type: 'Ubuntu', score: 'high' }], affected: [{ package: { name: 'linux' } }], ...o });
  const opts = { since: '2026-06-09', kev: new Set(['CVE-2026-2000']) };
  assert.equal(scopeOf(rec(), opts).cve, 'CVE-2026-1000');
  assert.equal(scopeOf(rec({ severity: [{ type: 'Ubuntu', score: 'medium' }] }), opts), null);
  assert.equal(scopeOf(rec({ severity: [{ type: 'Ubuntu', score: 'low' }], upstream: ['CVE-2026-2000'] }), opts).kev, true, 'CISA lists it: in scope at any priority');
  assert.equal(scopeOf(rec({ affected: [{ package: { name: 'linux-firmware' } }] }), opts), null, 'firmware is not the kernel');
  assert.equal(scopeOf(rec({ affected: [{ package: { name: 'openssl' } }] }), opts).kernel, false);
  assert.equal(scopeOf(rec({ published: '2026-01-01T00:00:00Z' }), opts), null, 'before the window');
  assert.equal(scopeOf(rec({ id: 'USN-7000-1' }), opts), null, 'a notice lists many CVEs and is not one item');
  // phase 2: CISA added it in the window, Ubuntu's record is older (CVE-2022-0995): in scope; control: not added in the window
  const old = rec({ upstream: ['CVE-2026-2000'], published: '2022-03-01T00:00:00Z' });
  assert.equal(scopeOf(old, { ...opts, kevWindow: new Set(['CVE-2026-2000']) }).cve, 'CVE-2026-2000');
  assert.equal(scopeOf(old, opts), null);
});

test('the coverage check: osv-ubuntu must be read whole, and its items are named by the incidents', () => {
  const snap = JSON.parse(readFileSync(join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json'), 'utf8'));
  const today = snap.read.slice(0, 10);
  const short = { ...snap, sources: snap.sources.map((s) => (s.id === 'osv-ubuntu' ? { ...s, records: s.records - 1 } : s)) };
  assert.ok(incomplete(short, today).some((w) => /osv-ubuntu: the archive holds/.test(w)), 'a record not read is an incomplete read');
  const dropped = { ...snap, ubuntu: snap.ubuntu.slice(1) };
  assert.ok(incomplete(dropped, today).some((w) => /osv-ubuntu: \d+ records kept/.test(w)), 'a record not kept is an incomplete read');
  const none = { ...snap, sources: snap.sources.filter((s) => s.id !== 'osv-ubuntu') };
  assert.ok(incomplete(none, today).includes('source osv-ubuntu is not in the snapshot'));
  const it = items(snap).filter((i) => i.classes.includes('linux'));
  assert.equal(it.length, snap.ubuntu.length);
  const named = new Map([...kernel.cves, ...packages.cves].map((c) => [c, ['x']]));
  const r = check({ snapshot: snap, named, declined: { entries: [] }, today });
  assert.equal(r.gaps.filter((g) => g.classes.includes('linux')).length, 0, 'every Ubuntu item is named by the incidents');
  const r2 = check({ snapshot: snap, named: new Map(), declined: { entries: [] }, today });
  assert.ok(r2.gaps.filter((g) => g.source === 'osv-ubuntu').length > 2000, 'control: without the incidents they are gaps');
});

test('the sweep files Ubuntu-only gaps as one issue; anything CISA lists still gets its own', () => {
  const g = (key, classes) => ({ key, classes, source: 'osv-ubuntu', component: 'Ubuntu linux', impact: 'Ubuntu priority high', releases: [] });
  const gaps = [g('CVE-2026-1', ['linux']), g('CVE-2026-2', ['linux']), g('CVE-2026-3', ['exploited', 'linux'])];
  assert.ok(ubuntuOnly(gaps[0]) && !ubuntuOnly(gaps[2]));
  const p = plan({ complete: true, gaps, read: 'x', since: 'y' }, []);
  assert.equal(p.length, 2);
  assert.match(p[0].title, /^Coverage gap: osv-ubuntu \(2 items, linux\)$/);
  assert.match(p[1].title, /^Coverage gap: CVE-2026-3 \(/);
  const again = plan({ complete: true, gaps, read: 'x', since: 'y' }, [{ number: 9, title: 'Coverage gap: osv-ubuntu (5 items, linux)', state: 'CLOSED' }]);
  assert.equal(again[0].do, 'reopen', 'the one issue is found again by its key and reopened');
});

// --- the zip reader ---------------------------------------------------------------------------------------------------
function zipOf(files) {
  const locals = [], cens = [];
  let off = 0;
  for (const [name, text] of files) {
    const raw = Buffer.from(text), data = deflateRawSync(raw), n = Buffer.from(name);
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(8, 8); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(raw.length, 22); lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(8, 10); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(raw.length, 24); ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, n, data); cens.push(ch, n);
    off += 30 + n.length + data.length;
  }
  const cen = Buffer.concat(cens), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cen.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cen, end]);
}

test('the zip reader reads every entry whole, and refuses an archive it cannot', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wl-zip-'));
  try {
    const f = join(dir, 'a.zip');
    writeFileSync(f, zipOf([['a.json', '{"id":"A"}'], ['b.json', '{"id":"B"}']]));
    const got = [];
    assert.equal(eachEntry(f, (n, d) => got.push(`${n}=${d}`)), 2);
    assert.deepEqual(got, ['a.json={"id":"A"}', 'b.json={"id":"B"}']);
    const z = zipOf([['a.json', '{"id":"A"}']]);
    writeFileSync(f, z.subarray(0, z.length - 10));
    assert.throws(() => eachEntry(f, () => {}), /zip:/, 'a cut archive');
    const lying = Buffer.from(z); lying.writeUInt16LE(5, lying.length - 12);
    writeFileSync(f, lying);
    assert.throws(() => eachEntry(f, () => {}), /end record says 5 entries/, 'a count that does not match');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
