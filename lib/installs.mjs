// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Installed software checked by reading files only, never by running anything it finds:
//   - a product's version, read from a file the product itself writes (GitLab's version files, Plex's Info.plist);
//   - the files a malicious package release drops into Python's site-packages, matched by SHA-256 (LiteLLM 1.107.0);
//   - container images already on this machine whose digest is a published bad one (listed by the engine; never pulled
//     or run).
import { createHash } from 'node:crypto';
import { runSync } from './run.mjs';
import { join, dirname, basename, relative } from 'node:path';
import { homedir, platform } from 'node:os';
import { readCapped, listDir, pathState, mayBeFolder, entriesByMetadata, realPath, isSystemFolder, unwalkedLinks, walkedTo, holdsMore, openErrno, refusedOr, isSiteName, venvOfPackages, venvPackages, gapLists, realPathAsWritten, hasDotDot, segmentTester, eachPiece, timesOf } from './files.mjs';
import { judgeVersion, findOnPath, cmp } from './binaries.mjs';
import { HOST_NOT_FOLLOWED, ENGINE_DENIED, engineHost, engineFailure } from './containers.mjs';
import { safe, saw } from './report.mjs';
import { judgePinned } from './lockfiles.mjs';

const MAX = 4 * 1024 * 1024; // version files and dropped scripts are small; anything larger isn't what we look for
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

const DENIED = 'could not look here (permission denied): run Wardlatch with sudo to check it';
/** Why a folder this check could not look in was not looked at: DENIED, unless the system refused it with EPERM, which
 *  sudo may not lift (lib/files.mjs refusedOr). Up to this fix every such row said DENIED (R2-N5). */
const deniedReason = (p, code = openErrno(p)) => (code === 'EPERM' ? `could not look here: ${refusedOr(p, DENIED, code)}` : DENIED);
// Folders this walk never enters, by name. Not hidden: every all-clear that rests on this walk names them
// (bin/wardlatch.mjs allClear(), `notSearched`), since `mkdir node_modules` is a hiding place like any other (WV-4).
export const NOT_WALKED = ['node_modules', '.git'];

/**
 * Expand a path pattern whose segments may contain `*` (no `**`), against the disk. `~` is the home folder.
 * A folder that is there but can't be opened is not "nothing here": its path goes into `denied` (when given), so the
 * caller can say UNKNOWN instead of reading the product as absent.
 * Where the walk got to goes into `reached` (when given): for each candidate, the deepest folder on the way to it that
 * is actually there. When the product is not installed nothing is returned, and `reached` is then the only true thing
 * the caller can put in a receipt (AUDIT-10: a SAFE row stood on a sentence from the incident file naming folders that
 * were not on this machine, because the code that looked had nothing to hand back).
 * A pattern with a '..' in it (from a variable, or the home folder) is put together as written, never cleaned up as
 * text, so the OS takes the '..' after the link before it, as the program that reads the folder does.
 */
export function expand(pattern, denied, reached) {
  const raw = pattern.replace(/^~(?=\/|$)/, homedir()), parts = raw.split('/');
  const at = hasDotDot(raw) ? (base, part) => (base.endsWith('/') ? `${base}${part}` : `${base}/${part}`) : join;
  let paths = [parts[0] === '' ? '/' : parts[0]];
  for (const part of parts.slice(1)) {
    if (!part) continue;
    const next = [];
    for (const base of paths) {
      if (!part.includes('*')) { next.push(at(base, part)); continue; }
      // as the disk reads names: on a Mac, a folder named in another case or Unicode form matches too (lib/files.mjs)
      const matches = segmentTester(part);
      const l = listDir(base);
      if (l.denied) { denied?.push(base); continue; }
      // a folder whose entries were read is a place this run opened, whether or not anything in it matched
      if (l.entries) reached?.push(base);
      for (const e of l.entries ?? []) if (matches(e.name)) next.push(at(base, e.name));
    }
    paths = next;
  }
  const out = paths.filter((p) => {
    const st = pathState(p);
    if (st === 'denied') denied?.push(p);
    return st !== 'gone' && st !== 'denied';
  });
  // The deepest folder on the way to each candidate that is there: /opt exists, /opt/gitlab does not, so /opt is where
  // the walk stopped and the only place it can honestly claim. A denied one is left out — it is already its own UNKNOWN
  // row, and a receipt names what was opened, never what was attempted (lib/binaries.mjs says the same of temp folders).
  for (const p of reached ? paths : []) {
    let d = p;
    while (d !== dirname(d) && pathState(d) === 'gone') d = dirname(d);
    if (['dir', 'file'].includes(pathState(d))) reached.push(d);
  }
  return out;
}

/**
 * What a fixed version may have left behind (`residueWhenFixed`, Docker Desktop's logs; pattern P9: the fixed version
 * is not the fixed state). cfg: { dir, before: 'YYYY-MM-DD' (the fix's release), what, reason, maxEntries? }. The
 * folder is walked, links not followed, and only names and times are read, never a file's contents. A file older than
 * the later of `before` and this copy of the app (its version file's ctime: when the update put it on this disk) was
 * written by a version before the fix: REVIEW, naming the folder, how many and the oldest. A folder that can't be read
 * (macOS protects other apps' containers) is UNKNOWN; none there, or nothing that old, leaves `r` SAFE, with the folder
 * in its receipt. → the row's verdict
 */
export function residue(cfg, versionFile, root, r) {
  const dir = (root + cfg.dir).replace(/^~(?=\/|$)/, homedir());
  const top = timesOf(dir);
  if (!top) return { ...r, searched: [...(r.searched ?? []), saw(`${dir}: not there`)] };
  const app = timesOf(versionFile);
  const cutoff = Math.max(Date.parse(`${cfg.before}T00:00:00Z`), app?.ctimeMs ?? -Infinity);
  const day = (ms) => new Date(ms).toISOString().slice(0, 10);
  const max = cfg.maxEntries ?? 100000;
  const old = []; let seen = 0;
  const stack = [dir];
  while (stack.length) {
    const d = stack.pop();
    const l = listDir(d);
    if (l.denied) return { status: 'UNKNOWN', reason: `${cfg.what} is at a version with the fix, but ${d} could not be listed (${refusedOr(d, 'permission denied', l.code)}), so whether ${cfg.what} logs written before the fix are still there is not known` };
    for (const e of l.entries ?? []) {
      if (++seen > max) return { status: 'UNKNOWN', reason: `${cfg.what} is at a version with the fix, but ${dir} holds more than ${max} entries, more than this check lists, so whether logs written before the fix are still there is not known` };
      const p = join(d, e.name), t = timesOf(p);
      if (!t) return { status: 'UNKNOWN', reason: `${cfg.what} is at a version with the fix, but ${p} could not be read, so whether logs written before the fix are still there is not known` };
      if (t.isDir) stack.push(p);
      else if (t.mtimeMs < cutoff) old.push({ p, t: t.mtimeMs });
    }
  }
  if (!old.length) return { ...r, searched: [...(r.searched ?? []), saw(`${dir}: ${seen} entries, none dated before ${day(cutoff)}`)] };
  old.sort((a, b) => a.t - b.t);
  return { status: 'REVIEW', residue: dir, reason: `${cfg.what} is at a version with the fix, but ${dir} still holds ${old.length} file${old.length === 1 ? '' : 's'} dated before ${day(cutoff)} (the oldest ${day(old[0].t)}), written by a version before it. ${cfg.reason}` };
}

/**
 * A version read from the product's own files. rule: { product, files: [{ path, re, label?, group?, maxBytes?,
 * reviewWhenFixed?, reviewFrom?, presentRe? }], fixedIn | bad | minVersion, affectedFrom?, fix }. `presentRe`: a shared file (dpkg's
 * status) speaks for the product only when it matches; otherwise the product isn't installed and nothing is reported. `path` may contain `*` segments. Files that
 * share a `group` describe one install: the first one that yields a version answers for it (Linux-package GitLab has
 * several). `reviewWhenFixed` turns SAFE into REVIEW with that reason (a source install that also needs its own patch); with
 * `reviewFrom`, only a SAFE at or past that version does.
 * → [{ status, path, version, label?, reason? }] (empty when the product isn't there). The real places the walk got to
 * go into `reached` (when given), for the all-clear's receipt (AUDIT-10): an out-parameter, as `denied` is, because a
 * property on the returned array would change what `deepEqual(rows, [])` sees.
 */
export function checkVersionFiles(rule, { root = '', reached, os = platform() } = {}) {
  const out = []; const seen = new Set(); const answered = new Set(); const kegs = new Set();
  // `onlyOn` (Deno, 16 Nov 2026): the vendor names the systems the flaw is on (Deno's advisory: macOS, not Linux or
  // Windows). Elsewhere a version below the fix is SAFE with `notAffectedOn` as its reason, and the receipt says which
  // system it was read on. Only EXPOSED changes: an unread version stays UNKNOWN wherever it is.
  const judged = (v, r) => (r.status === 'EXPOSED' && rule.onlyOn && !rule.onlyOn.includes(os)
    ? safe([saw(`version ${v}`), saw(`this system (${os})`)], { reason: `${r.reason}, but ${rule.notAffectedOn}` }) : r);
  for (const f of rule.files) {
    if (f.group && answered.has(f.group)) continue;
    const denied = [];
    const found = expand(root + f.path, denied, reached);
    const own = { ...(f.product ? { product: f.product } : {}), ...(f.fix ? { fix: f.fix } : {}), ...(f.reviewFix ? { reviewFix: f.reviewFix } : {}) };
    for (const path of denied) out.push({ group: f.group, status: 'UNKNOWN', path, version: '', label: f.label, ...own, reason: deniedReason(path) });
    for (const path of found) {
      // `onceByRealPath` (Xcode, release/0.1.19-candidate): one file reached by two entries (/Applications/Xcode.app's
      // version.plist, and the same file through xcode-select's link) is one install and one row
      const key = rule.onceByRealPath ? realPathAsWritten(path) ?? path : path;
      if (seen.has(key)) continue; seen.add(key);
      // `whenFound` (screenconnect-2026-09): the path being there is the answer, and nothing is read from it. An agent
      // folder with no version file this check knows is UNKNOWN; an app named for an attacker's instance is EXPOSED.
      if (f.whenFound) { out.push({ group: f.group, status: f.whenFound.status, path, version: '', label: f.label, ...own, reason: f.whenFound.reason }); continue; }
      // 0.1.18 (git): `versionFromRealPath`, a pattern whose first capture is the version in the place a link leads to
      // (Homebrew's opt/git is a link to the keg it uses, Cellar/git/<version>); nothing is read from the file itself
      if (f.versionFromRealPath) {
        const real = realPath(path) ?? '';
        const m = new RegExp(f.versionFromRealPath).exec(real), v = (m ?? [])[1] ?? '';
        // `onlyWhereItLeads` (the attack branch, A3): Homebrew's bin/deno, the copy a shell runs, read beside opt/deno; a
        // link there that leads to no keg is a program this check does not read (its notCovered), as before. The same
        // keg reached both ways is one row: its Homebrew prefix and version, once.
        if (!v && f.onlyWhereItLeads && real) continue;
        if (v) { const keg = `${real.slice(0, m.index)}\0${v}`; if (kegs.has(keg)) continue; kegs.add(keg); }
        if (!v) { out.push({ group: f.group, status: 'UNKNOWN', path, version: '', label: f.label, ...own, reason: `found, but where it leads (${real || 'could not be resolved'}) names no version` }); continue; }
        // `programRe` (A3t, release/0.1.19-candidate; the constant measured on Deno's 2.7.13 and 2.7.14 release builds,
        // 16 Nov 2026, COVERAGE-PROTOCOL D8): the keg's folder name is only a claim. The program in it (`programIn`, a
        // path inside the keg; none: the link leads to the program itself) is scanned for its own version, never run, and
        // the row stands only when the bytes name that one version and no other. A program that can't be read, names no
        // version, names several, or names another than its folder's is UNKNOWN: which one runs is not known.
        if (f.programRe) {
          const prog = f.programIn ? join(real, f.programIn) : real;
          const rx = new RegExp(f.programRe, 'gm'), named = new Set();
          const whole = eachPiece(prog, f.maxBytes ?? MAX, (t) => { for (const h of t.matchAll(rx)) if (h[1]) named.add(h[1]); });
          const said = [...named];
          const why = !whole ? `found in a keg folder named ${v}, but the program in it (${prog}) could not be read (or is larger than expected)`
            : !said.length ? `found in a keg folder named ${v}, but no version could be read from the program in it (${prog})`
              : said.length > 1 || said[0] !== v ? `found in a keg folder named ${v}, but the program in it (${prog}) says ${said.slice(0, 4).join(', ')}, so which version runs could not be read`
                : '';
          if (why) { out.push({ group: f.group, status: 'UNKNOWN', path: prog, version: '', label: f.label, ...own, reason: why }); continue; }
        }
        const r = judged(v, judgeVersion(v, f.rule ?? rule));
        out.push({ group: f.group, path: real, version: v, label: f.label, ...own, ...r, ...(r.searched ? { searched: [real, ...r.searched] } : {}) });
        if (f.group) answered.add(f.group);
        continue;
      }
      // `scan` (Terraform's and Deno's programs, 60 to 200 MB): the pattern is looked for in pieces of the file, never
      // the whole file at once, and the program is never run (lib/files.mjs eachPiece; a match across two pieces is seen
      // in the overlap). The first match answers; a file read to its end with no match is "no version could be read".
      // Every match is collected, not just the first (the attack branch of 16 Nov 2026, A1): a program can carry the
      // pattern twice, a fixed version's text in an unused section ahead of its own, and the first one read SAFE. Two
      // versions that would be judged alike answer as one; two that would not are UNKNOWN, below.
      let text = '', hits = [];
      if (f.scan) {
        const rx = new RegExp(f.re, 'gm');
        const seenHits = new Set();
        const whole = eachPiece(path, f.maxBytes ?? MAX, (t) => { for (const m of t.matchAll(rx)) if (m[1] && !seenHits.has(m[1])) { seenHits.add(m[1]); hits.push(m[1]); } });
        // a file not read to its end may hold another version after the cut: no answer from part of it
        if (!whole) { out.push({ group: f.group, status: 'UNKNOWN', path, version: '', label: f.label, ...own, reason: 'found, but the file could not be read (or is larger than expected)' }); continue; }
        text = hits[0] ?? '';
      } else {
        const buf = readCapped(path, f.maxBytes ?? MAX);
        if (!buf) { out.push({ group: f.group, status: 'UNKNOWN', path, version: '', label: f.label, ...own, reason: 'found, but the file could not be read (or is larger than expected)' }); continue; }
        text = buf.toString('utf8');
      }
      if (!f.scan && f.presentRe && !new RegExp(f.presentRe, 'm').test(text)) {
        // A shared file (dpkg's status) that names no record of the product says it is not installed, but only when the
        // file is whole. One cut short (it ends part way through a line, or is empty: dpkg ends every record with a line
        // break) may have lost the product's record, so that is UNKNOWN, never the all-clear (the never-a-false-SAFE
        // suite's b4d, release/0.1.19-candidate).
        if (!text.length || !text.endsWith('\n')) out.push({ group: f.group, status: 'UNKNOWN', path, version: '', label: f.label, ...own, reason: `found, but it is empty or ends part way through a line (it may have been cut short), so whether ${f.product ?? rule.product ?? 'the product'} is installed could not be read from it` });
        continue;
      }
      if (!f.scan) hits = [...new Set([...text.matchAll(new RegExp(f.re, 'gm'))].map((m) => m[1]).filter(Boolean))];
      const v = f.scan ? text : (text.match(new RegExp(f.re, 'm')) ?? [])[1] ?? '';
      if (!v) { out.push({ group: f.group, status: 'UNKNOWN', path, version: '', label: f.label, ...own, reason: 'found, but no version could be read from it' }); continue; }
      const verdicts = new Set(hits.map((h) => judged(h, judgeVersion(h, f.rule ?? rule)).status));
      if (verdicts.size > 1) { out.push({ group: f.group, status: 'UNKNOWN', path, version: '', label: f.label, ...own, reason: `found, but it names ${hits.length} versions (${hits.slice(0, 4).join(', ')}) that would be judged differently, and which one is in use could not be read from it` }); continue; }
      // 0.1.18 (Chrome's file, which now reads Brave, Vivaldi and Edge too): a file may name its own product, its own
      // version rule (`rule`, used in place of the shared one, never merged with it, so a key of Chrome's can't leak into
      // Brave's numbering), its own fix and review advice. `reviewAlways`: the vendor has named no fixed version, so a
      // version read is REVIEW with that reason whatever it is, never SAFE and never EXPOSED on a guess (Edge for Mac).
      let r = f.reviewAlways ? { status: 'REVIEW', reason: f.reviewAlways } : judged(v, judgeVersion(v, f.rule ?? rule));
      // `reviewAbove` (0.1.18, Chrome; an independent review's B1): a version on a line newer than every fixed line the
      // vendor names passes the version rule only by being bigger. No source says it has the fix (Chrome's Early Stable
      // 158.0.8127.18/.19 shipped on 4 Nov, before the exploit was reported on 6 Nov), so it is REVIEW with its own reason,
      // which never says it has the fix. Checked before reviewWhenFixed, whose words say it does.
      if (r.status === 'SAFE' && f.reviewAbove && cmp(v, f.reviewAbove.from) >= 0) r = { status: 'REVIEW', reason: f.reviewAbove.reason };
      // `reviewFrom` (0.1.18, FortiClient): only a version at or past it, the fixed one, becomes REVIEW. A version older
      // than the affected range (FortiClient 7.2) was never affected, and stays SAFE. Without the key, any SAFE does.
      if (r.status === 'SAFE' && f.reviewWhenFixed && !(f.reviewFrom && cmp(v, f.reviewFrom) < 0)) r = { status: 'REVIEW', reason: f.reviewWhenFixed };
      // `reviewBelow` (0.1.18, git): a build whose vendor backports fixes without changing the upstream number (Apple's
      // git, a distribution's package): below the fix is REVIEW with that reason, since the number alone doesn't settle it
      if (r.status === 'EXPOSED' && f.reviewBelow) r = { status: 'REVIEW', reason: `${r.reason}, by its upstream number; ${f.reviewBelow}` };
      // `reviewIfRe` (Xcode, release/0.1.19-candidate): the install says it is not the release the vendor's note is
      // about (a beta), so a version at or past the fix is REVIEW with that reason. With `inPath`, the pattern is matched
      // against where the path really leads (Xcode-beta.app, reached by name or through xcode-select's link), not the
      // file's text: a build number's trailing letter does not tell a beta from a release.
      if (r.status === 'SAFE' && f.reviewIfRe && new RegExp(f.reviewIfRe.re, 'm').test(f.reviewIfRe.inPath ? realPathAsWritten(path) ?? path : text)) r = { status: 'REVIEW', reason: f.reviewIfRe.reason };
      // `residueWhenFixed` (Docker Desktop, release/0.1.19-candidate; pattern P9): the update stops the leak but need not
      // remove what was written before it. At or past the fix, the folder is listed (names and dates only, never a
      // file's contents) for files older than the fix's release, or older than this copy of the app, whichever is later.
      if (r.status === 'SAFE' && f.residueWhenFixed) r = residue(f.residueWhenFixed, path, root, r);
      out.push({ group: f.group, path, version: v, label: f.label, ...own, ...r, ...(r.searched ? { searched: [path, ...r.searched] } : {}) });
      if (f.group) answered.add(f.group);
    }
  }
  // an install whose first file couldn't be read but another one answered keeps just the answer
  return out.filter((r) => !(r.status === 'UNKNOWN' && r.group && answered.has(r.group))).map(({ group, ...r }) => r);
}

// Where Python keeps installed packages: system and framework Pythons, Homebrew, per-user installs, pyenv, conda,
// pipx and uv. Virtual environments under the folders searched are added by sitePackagesDirs.
export const SITE_PATTERNS = [
  '/usr/lib/python3*/site-packages', '/usr/lib/python3/dist-packages', '/usr/lib64/python3*/site-packages',
  '/usr/local/lib/python3*/site-packages', '/usr/local/lib/python3*/dist-packages',
  '/opt/homebrew/lib/python3*/site-packages', '/opt/homebrew/opt/python*/Frameworks/Python.framework/Versions/*/lib/python3*/site-packages',
  '/Library/Frameworks/Python.framework/Versions/*/lib/python3*/site-packages',
  // Apple's own Python: where `sudo pip3` installs, and the Command Line Tools' and Xcode's. site.getsitepackages() on
  // /usr/bin/python3 names these, and until 2 Nov 2026 none was here, so a stealer in one read SAFE (seat 6's hypothesis 1).
  '/Library/Python/3*/site-packages',
  '/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/*/lib/python3*/site-packages',
  '/Applications/Xcode*.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/*/lib/python3*/site-packages',
  '~/Library/Python/3*/lib/python/site-packages', '~/.local/lib/python3*/site-packages',
  '~/.pyenv/versions/*/lib/python3*/site-packages',
  '~/miniconda3/lib/python3*/site-packages', '~/miniconda3/envs/*/lib/python3*/site-packages',
  '~/anaconda3/lib/python3*/site-packages', '~/anaconda3/envs/*/lib/python3*/site-packages',
  '~/miniforge3/lib/python3*/site-packages', '~/miniforge3/envs/*/lib/python3*/site-packages',
  '~/.conda/envs/*/lib/python3*/site-packages',
  '~/.local/pipx/venvs/*/lib/python3*/site-packages', '~/.local/share/pipx/venvs/*/lib/python3*/site-packages',
  '~/.local/share/uv/tools/*/lib/python3*/site-packages', '~/.local/share/uv/python/*/lib/python3*/site-packages',
  '/opt/venv/lib/python3*/site-packages', '/app/.venv/lib/python3*/site-packages',
  // uv's run/uvx environments, Poetry, Pipenv, virtualenvwrapper, pipx on macOS, conda's other homes, Homebrew formula
  // environments, asdf and mise, and the usual server folders
  '~/.cache/uv/archive-v0/*/lib/python3*/site-packages',
  '~/Library/Caches/pypoetry/virtualenvs/*/lib/python3*/site-packages', '~/.cache/pypoetry/virtualenvs/*/lib/python3*/site-packages',
  '~/.local/share/virtualenvs/*/lib/python3*/site-packages', '~/.virtualenvs/*/lib/python3*/site-packages',
  '~/Library/Application Support/pipx/venvs/*/lib/python3*/site-packages',
  '~/opt/anaconda3/lib/python3*/site-packages', '~/opt/anaconda3/envs/*/lib/python3*/site-packages',
  '~/opt/miniconda3/lib/python3*/site-packages', '~/opt/miniconda3/envs/*/lib/python3*/site-packages',
  '~/mambaforge/lib/python3*/site-packages', '~/mambaforge/envs/*/lib/python3*/site-packages', '~/micromamba/envs/*/lib/python3*/site-packages',
  '/opt/conda/lib/python3*/site-packages', '/opt/conda/envs/*/lib/python3*/site-packages',
  '/opt/miniconda3/lib/python3*/site-packages', '/opt/anaconda3/lib/python3*/site-packages',
  '/opt/homebrew/Caskroom/mini*/base/lib/python3*/site-packages', '/opt/homebrew/Caskroom/mini*/base/envs/*/lib/python3*/site-packages',
  '/opt/homebrew/Cellar/*/*/libexec/lib/python3*/site-packages', '/usr/local/Cellar/*/*/libexec/lib/python3*/site-packages',
  '/home/linuxbrew/.linuxbrew/lib/python3*/site-packages', '/home/linuxbrew/.linuxbrew/Cellar/*/*/libexec/lib/python3*/site-packages',
  '~/.asdf/installs/python/*/lib/python3*/site-packages', '~/.local/share/mise/installs/python/*/lib/python3*/site-packages',
  '/usr/local/lib64/python3*/site-packages',
  '/opt/*/venv/lib/python3*/site-packages', '/opt/*/.venv/lib/python3*/site-packages', '/srv/*/venv/lib/python3*/site-packages', '/srv/*/.venv/lib/python3*/site-packages',
];

/** Every site-packages folder on this machine that Wardlatch knows to look in, plus those of virtual environments
 *  (a folder with pyvenv.cfg) under `roots` and near the top of the home folder. Each folder once, however many links
 *  lead to it (a Linux venv's lib64 -> lib; Homebrew's opt/python, python3, python@3 aliases). Nothing in them is run.
 *  Folders on the known paths that exist but can't be opened go into `denied` (when given); the site-packages of a found
 *  virtual environment that can't be read go into `found` (always UNKNOWN: bin/wardlatch.mjs gaps()). Each of `roots`
 *  that was opened and walked goes into `walked` (when given): a folder the person asked about and in which no
 *  environment was found leaves nothing behind otherwise, so the all-clear could not say it had been searched
 *  (AUDIT-11). The folders below a root are not listed there — a receipt a reader cannot read through is no better
 *  than one they cannot check — and the roots are what was asked for. */
// `deep`: the folders below `roots` the depth cap stopped at that hold more to walk (holdsMore()); the
// quick look round the home folder reports none, as it reports no folder it cannot open.
// Where macOS keeps what it protects, relative to the home folder. A path and an errno, not a name: only EPERM, the refusal
// nobody can lift with chmod, at exactly these places. Round 6 tested the folder's NAME at any depth, so a locked
// ~/Documents/clients.photoslibrary holding a stealer read SAFE and the same folder called work read UNKNOWN (seat 6's R2).
const MAC_KEEPS = /^(?:\.Trash|Pictures\/(?:Photo Booth Library|[^/]*\.photoslibrary))$/;

// not .env: that is a file of secrets, and a link to one in a locked folder is no environment (seat 9's P2)
const VENV_NAME = /^(\.?venv|virtualenv|env)$/i;

/** The folders in PYTHONPATH (absolute ones; Python takes a relative one against the folder it starts in, which is not
 *  this run's). Python imports from them before site-packages, and runs a sitecustomize.py it finds there at start. */
export const pythonPathDirs = (env = process.env) => String(env.PYTHONPATH ?? '').split(':').filter((d) => d.startsWith('/'));

export function sitePackagesDirs({ roots = [], maxDepth = 5, patterns = SITE_PATTERNS, pythonPath = pythonPathDirs(), home = homedir(), homeDepth = 3, denied, found = denied, links = denied, walked, kept, deep } = {}) {
  // none of the gap lists is opt-in: one left out that the walk has something for makes it throw (lib/files.mjs gapLists(); R2-N9)
  const gap = gapLists('sitePackagesDirs()', { denied, found, links, deep });
  ({ denied, found, links, deep } = gap);
  const dirs = new Map();
  const listed = new Map(), maybeLinks = [];
  // each once by its real path as the OS resolves it (a pattern's folder may hold a '..' after a link: expand); such a
  // folder is named by that real path, so the files in it are put together from a path with no '..' left in it
  const add = (d) => { const real = realPathAsWritten(d) ?? d; if (!dirs.has(real)) dirs.set(real, hasDotDot(d) ? real : d); };
  // the known places (~/.local/lib/python3*/site-packages and the like) are where an install would be: a part that can't
  // be opened is a found place not looked at, always UNKNOWN, whoever owns it. PYTHONPATH's folders too (the attack branch
  // of 16 Nov 2026, A6): Python loads a package there ahead of the fixed copy in site-packages, and up to this fix a
  // vulnerable setuptools, or a stealer's install record or sitecustomize.py, in one read SAFE.
  for (const p of [...patterns, ...pythonPath]) for (const d of expand(p, found)) add(d);
  // report: whether a folder that can't be opened is a gap to report (under the searched folders) or not (the quick look
  // round the home folder, where macOS keeps folders it protects)
  // → whether `d` itself was opened, which the caller of a root needs for the receipt (the recursive calls ignore it)
  // A virtual environment's own package folders are checked (venvPackages()) and not walked, so they leave nothing
  // unsearched at the depth floor (holdsMore()'s `checked`); every other folder in a venv is walked like any folder.
  // `inVenv`: `d` is a venv this walk met, or inside one (holdsMore()).
  // `linked`: the quick look reached `d` through a link (below).
  const walk = (d, depth, report, skip = new Set(), inVenv = false, linked = false) => {
    if (depth < 0) { if (report && deep && holdsMore(d, NOT_WALKED, { checked: (p) => dirs.has(realPath(p) ?? p), inVenv })) deep.push(d); return false; }
    const l = listDir(d);
    // a folder under the searched ones that can't be opened: a virtual environment in it was not looked at
    // The quick look round the home folder reports it too: a stealer in ~/Documents read SAFE on any terminal without
    // access to it, against owner decision #33 (seat 5, 2 Nov 2026). What macOS keeps to itself on every Mac is left out
    // (MAC_KEEPS), measured on one Mac on 2 Nov 2026: reported, it makes every healthy run exit 2.
    // What is left out is still said: `kept` goes under the all-clear (seat 7's D13). One whose metadata says it holds
    // nothing is no gap, so an emptied Trash is proven and not merely skipped.
    // Through a link the place can be anywhere, so the path can't decide: EPERM behind a link on a Mac is kept too, which
    // is the shape of ~/OneDrive -> a folder macOS protects (WV-13), and anything else is UNKNOWN like a folder.
    if (l.denied) {
      const place = linked ? realPath(d) ?? d : d;
      if (!report && l.code === 'EPERM' && (linked ? platform() === 'darwin' : MAC_KEEPS.test(relative(home, d)))) { if (entriesByMetadata(place) !== 0 && !kept?.includes(place)) kept?.push(place); } else denied?.push(d);
      return false;
    }
    // only the walks of the searched folders count as having read a link's target: the quick look round the home folder
    // goes two levels and says nothing about what it cannot open, so its listing covered nothing (WV-3)
    if (report) walkedTo(listed, d, depth);
    for (const e of l.entries ?? []) {
      // pip install --target leaves a package folder with any name: a .dist-info in it is what marks it
      if (e.isDirectory() && e.name.endsWith('.dist-info')) add(d);
      // a link to a folder is looked at (a .venv that points elsewhere) but never walked into, so a loop can't trap it
      if (!(e.isDirectory() || e.isSymbolicLink()) || NOT_WALKED.includes(e.name) || isSystemFolder(e.name, d)) continue;
      const p = join(d, e.name);
      if (skip.has(p)) continue;
      // An environment is checked (its own package folders), so a link to it from elsewhere in a searched folder is no
      // gap (WV-9), and it is walked, all but its own package folders: up to R2-N4's fix it was not walked, so a venv
      // inside a project made with `python3 -m venv .` was never seen, and from 2ce50f0 to this fix its bin, include,
      // lib, share and etc were not (round 3's re-reads).
      // A LINK to one has its packages checked through it, and is not walked, as links never are: it is a link not
      // followed (bin/wardlatch.mjs gaps() says its packages were checked), unless this walk walked its target as deep.
      // Up to this fix the link marked its target as walked whole, so a venv inside the linked venv was never looked for
      // and had no row, and the run read SAFE (round 3's re-read 2).
      // The quick look reports no link and says nothing of most folders, but a place that says it is an environment and
      // can't be read is one: ~/app/.venv as a link to a locked target, or a folder of mode 0644, which lists but can't be
      // entered, read SAFE until 2 Nov 2026 (seat 7's D8). Only those: ~/OneDrive -> a protected folder is WV-13's.
      const cfg = pathState(join(p, 'pyvenv.cfg'));
      // A name that isn't valid UTF-8 can't be asked for at all, on Linux: at the floor nothing else would open it, and a
      // venv of that name read SAFE (seat 15's F1). \uFFFD is what such a name comes back as (lib/files.mjs isGone()).
      if (!report && cfg === 'denied' && (e.isDirectory() ? listDir(p).entries || e.name.includes('\uFFFD') : VENV_NAME.test(e.name))) { denied?.push(p); continue; }
      if (cfg === 'file') {
        for (const sp of venvPackages(p, found)) add(sp);
        if (e.isDirectory()) { if (report) walkedTo(listed, p, Infinity); walk(p, depth - 1, report, skip, true, linked); }
        else if (report) maybeLinks.push({ path: p, need: depth - 1 });
      } else if (isSiteName(e.name, d) && pathState(p) === 'dir') {
        // a site-packages folder below a folder given with --paths (--paths .venv/lib): checked, as one inside a venv is.
        // A venv's own is not walked (VENV_PACKAGES_SAID); any other is a folder like any other,
        // walked, and a link of the name is a link not followed. From 53c3029 to this fix the name alone stopped the
        // walk, and let a link escape the link rule: a venv behind either read SAFE (R2-N2).
        add(p);
        if (venvOfPackages(p)) continue;
        if (e.isDirectory()) walk(p, depth - 1, report, skip, inVenv, linked);
        else if (report) maybeLinks.push({ path: p, need: depth - 1 });
      } else if (e.isDirectory()) walk(p, depth - 1, report, skip, inVenv, linked);
      // a link to a folder that is not itself an environment is recorded, never followed: an environment deeper inside
      // it was passed over in silence before, and the run still read SAFE.
      else if (report && e.isSymbolicLink() && mayBeFolder(p)) maybeLinks.push({ path: p, need: depth - 1 });
      // The quick look has no gap list for links, so it goes through one as it goes into a folder, no deeper, which the
      // depth keeps from looping: ~/app/proj as a link to a project read SAFE, reachable or locked (F7), and a row per
      // link made every run exit 2 (WV-13: ~/OneDrive -> ~/Library/CloudStorage/OneDrive-Personal). Only one that leads
      // to a folder: past a locked folder a link can't be told from a link to a file, which is seat 9's P2 (~/app/.env).
      else if (!report && e.isSymbolicLink() && pathState(p) === 'dir') walk(p, depth - 1, false, skip, inVenv, true);
    }
    return true;
  };
  // A folder given with --paths that IS an environment, or a site-packages folder, is checked itself. Up to this fix only
  // its entries were tested for pyvenv.cfg, so `--paths <the venv>` (what the trust check's advice for a linked venv
  // told people to do) read SAFE with the venv named in the receipt and the stealer's install record inside it (WV-1).
  // Every folder given with --paths is walked; one that is an environment is walked past its own package folders (R2-N1).
  for (const r of roots) {
    const isEnv = pathState(join(r, 'pyvenv.cfg')) === 'file';
    if (isEnv) for (const sp of venvPackages(r, found)) add(sp);
    else if (isSiteName(basename(r), dirname(r)) && pathState(r) === 'dir') add(r);
    if (walk(r, maxDepth, true, undefined, isEnv || Boolean(venvOfPackages(r)))) walked?.push(r);
  }
  // virtual environments outside the folders searched (~/Desktop/x/venv, ~/project/.venv), a few levels deep only,
  // through a link as through a folder
  if (home) walk(home, homeDepth - 1, false, new Set(roots));
  // a link into a folder this walk already listed is not a gap: its bytes were read (lib/files.mjs unwalkedLinks)
  if (links) links.push(...unwalkedLinks(maybeLinks, listed).map((c) => c.path));
  gap.done();
  return [...dirs.values()];
}

/**
 * The files a malicious release drops into site-packages. rule: { iocFiles: [{ name, sha256 }], distInfo?: [names] }.
 * A file whose name and SHA-256 both match is EXPOSED; a dropped-file name with other contents is REVIEW (a variant, or
 * a file of the same name: sitecustomize.py has legitimate uses); the bad release's install record is EXPOSED.
 * No rule can silence that REVIEW: the option that did read a stealer changed by one byte as SAFE (owner, 2 Nov 2026).
 * → [{ status, dir, what, reason }]
 */
export function checkSitePackages(rule, dirs, denied = [], { os = platform() } = {}) {
  const out = denied.map((dir) => ({ status: 'UNKNOWN', dir, what: 'folder', reason: deniedReason(dir) }));
  for (const dir of dirs) {
    // one listing per folder: a folder that can't be read is UNKNOWN, never an empty one
    const l = listDir(dir);
    if (l.denied) { out.push({ status: 'UNKNOWN', dir, what: 'folder', reason: deniedReason(dir, l.code) }); continue; }
    const names = new Set((l.entries ?? []).map((e) => e.name));
    for (const ioc of rule.iocFiles ?? []) {
      // Python runs these at start as it does the file: the package, and either compiled with no source beside it
      // (seat 7's D12; seat 9's P1, Apple's Python 3.9.6 ran each). They can't be matched against the published file.
      const stem = ioc.name.endsWith('.py') ? ioc.name.slice(0, -3) : null;
      if (stem) for (const form of [`${stem}/__init__.py`, `${stem}/__init__.pyc`, `${stem}.pyc`]) {
        if (pathState(join(dir, form)) !== 'gone') out.push({ status: 'REVIEW', dir, what: form, reason: `Python runs this each time it starts, as it does ${ioc.name}, and it isn't the published file` });
      }
      if (!names.has(ioc.name)) continue;
      const buf = readCapped(join(dir, ioc.name), MAX);
      const h = buf ? sha256(buf) : '';
      if (h && [].concat(ioc.sha256).includes(h)) out.push({ status: 'EXPOSED', dir, what: ioc.name, reason: `${ioc.name} is the malicious file (SHA-256 ${h})` });
      // a name nothing legitimate puts in site-packages (cook.pth): a variant, a padded copy or an unreadable one is
      // still the malware, so the name alone is EXPOSED, not a review line that leaves the exit code at 0
      else if (ioc.nameAlone === 'EXPOSED') out.push({ status: 'EXPOSED', dir, what: ioc.name, reason: buf ? `${ioc.name} is a variant of the malicious file (SHA-256 ${h}); nothing legitimate installs a file of this name` : `${ioc.name} is there (it could not be read to compare); nothing legitimate installs a file of this name` });
      // a file of a name with legitimate uses (sitecustomize.py) that couldn't be compared was not looked at
      else if (!buf) out.push({ status: 'UNKNOWN', dir, what: ioc.name, reason: `${ioc.name} is there but could not be read (or is larger than 4 MB), so it was not compared` });
      else out.push({ status: 'REVIEW', dir, what: ioc.name, reason: `a ${ioc.name} that isn't the known malicious one (SHA-256 ${h}); check what put it there` });
    }
    for (const name of rule.distInfo ?? []) {
      if (names.has(name)) out.push({ status: 'EXPOSED', dir, what: name, reason: `the compromised release is installed here (${name})` });
    }
    // 0.1.18 (GPUStack): a package's version from its install record's name, <name>-<version>.dist-info (pip writes the
    // name normalized; matched in any case). Below `minVersion`: EXPOSED with `why` (the KEV-listed flaw). At or past it
    // but below `exposedBelow`: EXPOSED too, with `exposedWhy`, for a later fix that is not in CISA's catalog, so its
    // wording is "fixed in", never "exploited" (the owner, 13 Nov 2026). A pre-release of a fixed version is older than the
    // fix (lib/binaries.mjs judgeVersion).
    for (const d of rule.distVersions ?? []) {
      const rx = new RegExp(`^${d.name.replace(/[-_.]/g, '[-_.]')}-([0-9][^-]*)\\.dist-info$`, 'i');
      for (const n of names) {
        const v = (rx.exec(n) ?? [])[1];
        if (!v) continue;
        // `ranges` (release/0.1.19-candidate: Starlette, the MCP Python SDK, FastMCP): the advisory's affected ranges,
        // judged as a lockfile's pin is (lib/lockfiles.mjs judgePinned): a plain release only, so a pre-release or a
        // local build is UNKNOWN; with `fixNeedsConfig`, a version at or past the fix is REVIEW (pattern P9), never SAFE
        if (d.ranges) {
          const r = judgePinned(v, { name: d.product, ranges: d.ranges, source: d.source, fixNeedsConfig: d.fixNeedsConfig });
          if (r.status !== 'SAFE') out.push({ status: r.status, dir, what: n, version: v, reason: r.reason, ...(r.status === 'REVIEW' && d.reviewFix ? { reviewFix: d.reviewFix } : {}) });
          continue;
        }
        const low = judgeVersion(v, { minVersion: d.minVersion });
        if (low.status === 'UNKNOWN') out.push({ status: 'UNKNOWN', dir, what: n, version: v, reason: low.reason });
        // `onlyOn` (setuptools, 16 Nov 2026): a flaw in how a Mac's disk matches names is not on Linux, so there a
        // version below the fix adds no row, and the incident's all-clear (`safeText`) says the flaw is a Mac's only
        else if (low.status === 'EXPOSED' && d.onlyOn && !d.onlyOn.includes(os)) continue;
        else if (low.status === 'EXPOSED') out.push({ status: 'EXPOSED', dir, what: n, version: v, reason: `${d.product} ${v} is below ${d.minVersion}, ${d.why}${d.exposedBelow ? `; it is also below ${d.exposedBelow}: ${d.exposedWhy}` : ''}` });
        else if (d.exposedBelow && judgeVersion(v, { minVersion: d.exposedBelow }).status === 'EXPOSED') out.push({ status: 'EXPOSED', dir, what: n, version: v, reason: `${d.product} ${v} has the fix for ${d.cve}, but is below ${d.exposedBelow}: ${d.exposedWhy}` });
      }
    }
  }
  return out;
}

/** Every local image of a container engine as `repository:tag@digest` (the digest may be `<none>`). Read from the
 *  engine's own list; nothing is pulled or run. → [] when the engine isn't there, null when its daemon isn't running,
 *  { error } when it is there but couldn't be asked (permission, no answer, too much output): that is not "no images". */
export function localImageDigests(engine) {
  const bin = findOnPath(engine);
  if (!bin) return [];
  try {
    const out = runSync(bin, ['images', '--digests', '--no-trunc', '--format', '{{.Repository}}:{{.Tag}}@{{.Digest}}'], { purpose: 'engine', env: engineHost().env, timeout: 15000, maxBuffer: 64 * 1024 * 1024 });
    // an image loaded with `docker load` or tagged locally has no repo digest (`@<none>`): kept, so its tag is still checked
    // a dangling image with no digest (`<none>:<none>@<none>`) has nothing to match and is left out
    // A row with a digest is kept whatever its name: a dangling image can be the compromised one.
    const lines = out.split('\n').map((l) => l.trim()).filter(Boolean);
    if (lines.length && !lines.some((l) => l.includes('@'))) return { error: 'gave a list of images that could not be read' };
    return lines.filter((l) => l.includes('@') && !(l.startsWith('<none>') && l.endsWith('@<none>')));
  } catch (e) {
    // lib/containers.mjs engineFailure(): the same rule as for running containers
    const err = String(e.stderr ?? '');
    const why = engineFailure(e);
    if (why === 'missing') return [];
    if (why === 'denied') return { error: ENGINE_DENIED };
    if (why === 'not-running') return engineHost().refused.some((k) => k.endsWith('_HOST')) ? { error: HOST_NOT_FOLLOWED } : null;
    if (why === 'timeout') return { error: 'did not answer within 15 seconds' };
    if (why === 'too-much') return { error: 'listed more images than could be read' };
    return { error: `could not list its images (${(err.trim().split('\n')[0] || e.code || e.message).slice(0, 160)})` };
  }
}

/** Local images whose digest is one of the published bad ones. rule: { dockerDigests: [sha256:…] } */
export function checkImages(rule, digestsByEngine) {
  const bad = new Set(rule.dockerDigests ?? []);
  const prefixes = rule.dockerDigestPrefixes ?? [];                  // where the vendor published only a short digest
  const badTags = new Set((rule.dockerTags ?? []).map((t) => t.toLowerCase())); // repository:tag that only ever named the bad image
  // Tags that named the bad image only for a while: one pulled then is compromised, one pulled since is not, and a local
  // list doesn't say when. So a tag here with an unlisted digest is a question, not a finding.
  const movedTags = new Set((rule.dockerTagsMoved ?? []).map((t) => t.toLowerCase()));
  const out = [];
  for (const [engine, list] of Object.entries(digestsByEngine)) {
    for (const ref of list ?? []) {
      const at = ref.lastIndexOf('@'), d = ref.slice(at + 1), name = ref.slice(0, at);
      if (bad.has(d) || prefixes.some((p) => d.startsWith(p))) out.push({ status: 'EXPOSED', engine, what: ref, reason: `this image is the compromised one (${d})` });
      else if (badTags.has(name.replace(/^docker\.io\//, '').toLowerCase())) out.push({ status: 'EXPOSED', engine, what: ref, reason: `${name} only ever named the compromised image` });
      else if (movedTags.has(name.replace(/^docker\.io\//, '').toLowerCase())) out.push({ status: 'REVIEW', engine, what: ref, reason: `${name} named the compromised image for a while, and this digest is not on the published list: check when this image was pulled` });
      else { const v = imageVersion(rule.dockerVersions, name); if (v) out.push({ engine, what: ref, ...v }); }
    }
  }
  return out;
}

/** `dockerVersions` (coverage phase 2, 9 Dec 2026: TeamCity and Kestra run as images, and their tags are versions):
 *  [{ repos: ['jetbrains/teamcity-server'], tagRe: '^(\\d+\\.\\d+(?:\\.\\d+)?)$', product, cve, ...a judgeVersion rule }].
 *  A local image of a listed repository is judged by the version its tag names. A tag that names none (latest, a
 *  date, <none>) can't say which release the image is: REVIEW, never SAFE. → { status, reason } or null (not listed). */
export function imageVersion(rules, name) {
  const at = name.lastIndexOf(':'), slash = name.lastIndexOf('/');
  const repo = (at > slash ? name.slice(0, at) : name).replace(/^docker\.io\//, '').replace(/^library\//, '').toLowerCase();
  const tag = at > slash ? name.slice(at + 1) : '';
  for (const r of rules ?? []) {
    if (!r.repos.some((x) => x.toLowerCase() === repo)) continue;
    const m = new RegExp(r.tagRe).exec(tag);
    if (!m) return { status: 'REVIEW', reason: `${r.product}'s tag "${tag || '<none>'}" does not say which release this image is: look at the version it reports (${r.cve}: ${r.fixText})` };
    const j = judgeVersion(m[1], r);
    if (j.status === 'EXPOSED') return { status: 'EXPOSED', version: m[1], reason: `${r.product} ${m[1]} (${r.cve}: ${r.why}): ${j.reason}` };
    if (j.status === 'UNKNOWN') return { status: 'UNKNOWN', version: m[1], reason: j.reason };
    return null;
  }
  return null;
}

