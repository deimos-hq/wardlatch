// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Ubuntu's CVE records, as OSV publishes them (osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip), read for the
// coverage protocol's `osv-ubuntu` source (docs/COVERAGE-PROTOCOL.md) and for the data of the linux-kernel and
// ubuntu-packages incidents (scripts/coverage/ubuntu-data.mjs). One scope for both, so the incidents name exactly the
// items the coverage check counts. Maintainer's tooling only: Wardlatch never reads the archive.
//
// The scope (owner, 9 Dec 2026, choice L1 in docs/COVERAGE-EXPANSION-PLAN.md): a record published in the window whose
// affected packages include the Linux kernel or a package of DESKTOP, and that Ubuntu rates `high` or `critical` (its
// own priority, severity type "Ubuntu"), or whose CVE is in CISA's KEV catalog.

/** Kernel source packages: linux and linux-<flavour>[-<version>], not linux-firmware (firmware blobs, not the kernel). */
export const isKernel = (name) => /^linux(-|$)/.test(String(name)) && name !== 'linux-firmware';
/** The packages that run on a desktop or developer machine (plan phase 1), by Ubuntu source package name. */
export const DESKTOP = /^(openssl|openssl3|gnutls28|glibc|sudo|policykit-1|polkit|openssh|systemd|curl|git|python3\.\d+|libarchive|nss|ca-certificates|libxml2|expat|zlib|xz-utils|bash|ffmpeg|firefox|thunderbird|ghostscript|cups)$/;
/** A standard Ubuntu release's ecosystem ("Ubuntu:24.04:LTS", "Ubuntu:25.10"); Pro, FIPS, Realtime and the like are not. */
export const STANDARD = /^Ubuntu:(\d\d\.\d\d)(?::LTS)?$/;
export const PRIORITIES = ['high', 'critical'];

export const priorityOf = (r) => ((r.severity ?? []).find((s) => s?.type === 'Ubuntu') ?? {}).score ?? 'none';
/** The CVE a record is about: its upstream CVE, else its own id (an Ubuntu-only record). */
export const cveOf = (r) => (r.upstream ?? []).find((u) => /^CVE-\d{4}-\d{4,}$/.test(u)) ?? r.id;
const names = (r) => [...new Set((r.affected ?? []).map((a) => a?.package?.name).filter(Boolean))].sort();

/** The record's place in the scope → null when out of it, else { cve, priority, kev, kernel, packages, published }. */
export function scopeOf(r, { since, kev, kevWindow = new Set() }) {
  if (!r || typeof r.id !== 'string') throw new Error('an Ubuntu record without an id');
  // one record per CVE: Ubuntu's security notices (USN-, LSN-) list many CVEs each and are not items
  if (!/^UBUNTU-CVE-/.test(r.id)) return null;
  const published = String(r.published ?? '').slice(0, 10);
  // a CVE CISA added in the window is in scope however old Ubuntu's record is (phase 2, 9 Dec 2026: CVE-2022-0995 was
  // added on 26 Aug 2026, and its record dates from 2022, so the window alone left the exploited flaw out)
  if (!published || (published < since && !kevWindow.has(cveOf(r)))) return null;
  const pkgs = names(r);
  const kernel = pkgs.some(isKernel);
  const desktop = pkgs.filter((n) => DESKTOP.test(n));
  if (!kernel && !desktop.length) return null;
  const cve = cveOf(r), priority = priorityOf(r), isKev = kev.has(cve);
  if (!PRIORITIES.includes(priority) && !isKev) return null;
  return { cve, priority, kev: isKev, kernel, packages: (kernel ? ['linux', ...desktop] : desktop).slice(0, 6), published };
}

/** The fixed versions a record's affected entry gives (none: no fix released for that package in that release). */
export const fixedOf = (a) => (a.ranges ?? []).flatMap((x) => x.events ?? []).filter((e) => e.fixed).map((e) => e.fixed);
/** The release codename an entry's purl names ("…&distro=noble"), or ''. */
export const codenameOf = (a) => (String(a?.package?.purl ?? '').match(/[?&]distro=([a-z]+)(?:&|$)/) ?? [])[1] ?? '';

/** A list of indices as a bitset, base64 (bit i of byte i>>3, low bit first). lib/ubuntu.mjs `has` reads it. */
export function bits(indices, size) {
  const b = Buffer.alloc(Math.ceil(size / 8));
  for (const i of indices) b[i >> 3] |= 1 << (i & 7);
  return b.toString('base64');
}
