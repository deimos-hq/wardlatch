#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Wardlatch: does the wrong key still turn? Checks whether the runtimes on this machine still trust a compromised
// certificate authority, by asking each one to connect to public test hosts signed with the compromised keys.
// Runs locally. Sends nothing anywhere except TLS connections to those test hosts and two control sites. Changes nothing.
// A free tool from Deimos AI LLC · Apache-2.0
import { setBeforeExit } from '../lib/crash.mjs';
import { join, dirname, basename, delimiter, isAbsolute, resolve } from 'node:path';
import { homedir, platform } from 'node:os';
import { fileURLToPath } from 'node:url';
import { discover, SYSTEM_BUNDLES, NOT_WALKED as TRUST_NOT_WALKED } from '../lib/discover.mjs';
import { canaryExpired, check, reachable, pipListRows, appCertifiRows } from '../lib/probe.mjs';
import { droppedNodeOptions } from '../lib/run.mjs';
import { checkBinaryAll, findOnPath, tmpTraces, tempDirs } from '../lib/binaries.mjs';
import { checkVersionFiles, sitePackagesDirs, checkSitePackages, localImageDigests, checkImages, NOT_WALKED as VENV_NOT_WALKED, SITE_PATTERNS, expand, enginesOffPath } from '../lib/installs.mjs';
import { checkBundled, appleCacheCopies } from '../lib/brotli.mjs';
import { checkAppleParity } from '../lib/appleparity.mjs';
import { listContainers, checkContainer, engineHost } from '../lib/containers.mjs';
import { reposUnder, workflowsAddedSince, windowStart, NOT_WALKED as REPO_NOT_WALKED, NESTED_SAID } from '../lib/workflows.mjs';
import { scanRepo } from '../lib/secrets.mjs';
import { wordpressUnder, checkCore, checkSite, checkPluginsFolder, isCopyName, NOT_WALKED as WP_NOT_WALKED } from '../lib/wordpress.mjs';
import { scanHeaders } from '../lib/headers.mjs';
import { kevLines, kevRows } from '../lib/kev.mjs';
import { pathState, readText, listDir, realPath, entriesByMetadata, denialCode, mandatoryRefusal, statBits, epermCauses, VENV_PACKAGES_SAID, joinAsWritten } from '../lib/files.mjs';
import { bundlesToMeasure, measureBundle, readNotebook, compareWithNotebook, nextEntries, serialize, writeNotebook } from '../lib/notebook.mjs';
import { ownedByPerson, ownerName } from '../lib/owners.mjs';
import { safe, saw, withdrawUnreceipted } from '../lib/report.mjs';
import { escapeHidden, escapeJsonHidden } from '../lib/escape.mjs';
import { trustFix, readMacosRelease, appleVersionLabel, appleNote, appleFixState, appleUnknownNote, appleFileCheck, appleSystemRow, appleCveRow, backupRows, certPemReviewRow, macosUpdateRow } from '../lib/macos.mjs';
import { checkSshole } from '../lib/sshd.mjs';
import { checkPySsl } from '../lib/pyssl.mjs';
import { checkLinuxKernel, checkUbuntuPackages } from '../lib/ubuntu.mjs';
import { lockfilesUnder, checkLockfile, pyLockKind, LOCK_DEPTH, NOT_WALKED as LOCK_NOT_WALKED } from '../lib/lockfiles.mjs';
import { measure as measureReach, lines as reachLines, toJson as reachJson } from '../lib/reach.mjs';
import { checkIocs } from '../lib/iocs.mjs';
import { checkClaudeCode } from '../lib/claudecode.mjs';
import { fixAge, effectiveNow } from '../lib/clock.mjs';

// npx puts the current project's node_modules/.bin, and each parent folder's, first on PATH. Wardlatch finds git,
// python3, node, curl, php, go and the container engines on PATH and runs some of them, so a project could otherwise
// have it run the project's own programs. Those folders, and any relative entry, are dropped before anything runs.
// npx also starts Wardlatch with the project's own node_modules/.bin/node if it has one, and applies the project's
// .npmrc, before any of this runs; nothing here can undo either: run it from your home folder, as the README says.
// When nothing is left (PATH unset, or made only of dropped entries), PATH is /usr/bin:/bin, as Node itself assumes for
// an unset PATH. An empty PATH would make a bare program name resolve in the current folder.
// A PATH entry written ~/bin (export PATH="~/bin:$PATH", the quotes keep the ~) is searched by bash and macOS's /bin/sh,
// which put the home folder in front of it, so a script or service started by either runs ~/bin's program; zsh and dash
// skip it. Up to the attack branch of 16 Nov 2026 (A4) it was dropped as relative, and a php there, the one bash runs,
// was never checked while a fixed one later on PATH read SAFE. It is read as bash reads it: it can only add a copy.
const tilde = (d) => (d === '~' || d.startsWith('~/') ? `${homedir()}${d.slice(1)}` : d);
const kept = (process.env.PATH ?? '').split(delimiter).map(tilde).filter((d) => d && isAbsolute(d) && !/[\\/]node_modules[\\/]\.bin[\\/]?$/.test(d));
process.env.PATH = kept.length ? kept.join(delimiter) : ['/usr/bin', '/bin'].join(delimiter);
// Programs run from /, so a relative CA file or folder in the person's own environment is made absolute first, against
// the folder Wardlatch was started from, as their own programs would read it: put in front of it as written, so a '..'
// in it is still taken after the link before it (path.resolve cleaned it up as text, which may be another file).
const absolute = (p) => joinAsWritten(process.cwd(), p);
for (const k of ['SSL_CERT_FILE', 'SSL_CERT_DIR', 'CURL_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS', 'REQUESTS_CA_BUNDLE']) {
  if (!process.env[k]) continue;
  // SSL_CERT_DIR may be a list of folders
  process.env[k] = k === 'SSL_CERT_DIR' ? process.env[k].split(delimiter).map((d) => (d && !isAbsolute(d) ? absolute(d) : d)).join(delimiter)
    : isAbsolute(process.env[k]) ? process.env[k] : absolute(process.env[k]);
}

const LIB = join(dirname(fileURLToPath(import.meta.url)), '..', 'lib');
const VERSION = JSON.parse(readText(join(LIB, '..', 'package.json'), 1024 * 1024)).version;
const args = process.argv.slice(2);
const flag = (f) => args.includes(f);
// Names shown come from the disk, git, container engines and the incident data, and can carry terminal control
// characters (a planted plugin folder could try to erase its own line), line separators, bidi overrides, zero-width and
// tag characters (an instruction an agent reads and a person cannot see). They are printed escaped, never interpreted:
// lib/escape.mjs says which characters, and why. Up to this fix this escaped C0 and C1 controls only (W1).
const clean = escapeHidden;

// `wardlatch fix` (docs/FIX.md): a separate command, in its own module, that the scan below never reaches. It runs this
// same file again, as a child process with --json, for the scan it plans from; nothing in the scan imports it.
if (args[0] === 'fix') {
  const { fixMain, realIo } = await import('../lib/fixcli.mjs');
  const incs = (listDir(join(LIB, 'incidents')).entries ?? []).map((e) => e.name).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(readText(join(LIB, 'incidents', f), 4 * 1024 * 1024)));
  const fixIo = realIo({ bin: fileURLToPath(import.meta.url), incidents: incs, version: VERSION });
  const code = await fixMain(args.slice(1), fixIo);
  fixIo.done();
  await new Promise((done) => { process.stdout.write('', done); });
  process.exit(code);
}
// `wardlatch snapshot` / `wardlatch diff` (docs/DIFF.md): differential verification, in their own module. `snapshot`
// writes a JSON fingerprint of the tracked components now; `diff` compares two and says whether a claimed fix landed,
// regressed, or was a silent/incomplete rebuild. Read-only; the scan below never reaches them.
if (args[0] === 'snapshot' || args[0] === 'diff') {
  const { diffMain } = await import('../lib/diffcli.mjs');
  const code = await diffMain(args, { version: VERSION });
  await new Promise((done) => { process.stdout.write('', done); });
  process.exit(code);
}
// Every option is a known one, and an option that takes a value has one: a typo is refused, not quietly ignored.
const FLAGS = ['-h', '--help', '--list', '--json', '--no-containers', '--reach', '--apple-parity'];
const VALUED = ['--paths', '--incident', '--notebook'];
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (VALUED.includes(a)) {
    // an empty value is an unset variable in a script (--paths "$DIR"): refused, not resolved to the current folder
    if (args[i + 1] === undefined || args[i + 1] === '' || args[i + 1].startsWith('-')) { console.error(`${a} needs a value (try --help)`); process.exit(2); }
    i++;
  } else if (!FLAGS.includes(a)) { console.error(`unknown option "${clean(a)}" (try --help)`); process.exit(2); }
}
// one notebook: two would each be written with half of what the other knew
const notebookArgs = args.filter((a, i) => args[i - 1] === '--notebook');
if (notebookArgs.length > 1) { console.error('--notebook can be given once (try --help)'); process.exit(2); }

if (flag('-h') || flag('--help')) {
  console.log(`wardlatch ${VERSION}: does the wrong key still turn?

  npx wardlatch@latest             check this machine against every current incident
  npx wardlatch@latest --paths ~/code   where to look for Python environments, git repositories, lockfiles and WordPress sites (repeatable)
  npx wardlatch@latest --incident <id>  only that incident (repeatable; --list shows them)
  npx wardlatch@latest --json      machine-readable output
  npx wardlatch@latest --no-containers  skip Docker and Podman (running containers and local images)
  npx wardlatch@latest --notebook <file>  keep a notebook of what this run measured in the system CA bundle, and
                                   warn if a fix has been undone since the last run (off unless given, and when run
                                   as root; it writes that file, by a new file beside it renamed over it, and nothing
                                   else)
  npx wardlatch@latest --reach     instead of the incident checks: which guarded data and credential files a program
                                   started from this terminal could open now (opens and closes each, reads nothing, exit 0)
  npx wardlatch@latest fix         a separate command: update an npm lockfile the scan reads EXPOSED, printing every
                                   command first and running one only when you type it back (fix --help)
  npx wardlatch@latest snapshot    print a JSON fingerprint of the tracked system programs now (SHA-256, version and
                                   byte-marker verdict) to stdout — run it before and after an OS update: snapshot > before.json
  npx wardlatch@latest diff <before.json> <after.json>  compare two snapshots: did a claimed fix actually land, or did
                                   the bytes change under the same version (a silent or incomplete patch)?

Run it from your home folder, not inside a project: npx also starts Wardlatch with the project's own
node_modules/.bin/node if it has one, and applies its .npmrc; Wardlatch can't undo either.
Exit code: 0 nothing exposed and nothing failed · 1 something is exposed · 2 something could not be tested ("review" lines don't change it).
Runs locally. Sends nothing anywhere except TLS connections to the incidents' public test hosts and two control sites
(and what your container engine sends, if your docker context points at a remote one; a remote DOCKER_HOST is not followed,
a local socket is). The scan changes nothing; only wardlatch fix changes anything, and only what you confirm.`);
  process.exit(0);
}
const incidents = (listDir(join(LIB, 'incidents')).entries ?? []).map((e) => e.name).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(readText(join(LIB, 'incidents', f), 4 * 1024 * 1024))).sort((a, b) => b.date.localeCompare(a.date));
// a malformed KEV row is a broken incident file: it stops the run here (exit 2), before any line is printed
for (const i of incidents) kevRows(i);
if (flag('--list')) { for (const i of incidents) console.log(clean(`${i.id}  ${i.date}  ${i.title}`)); process.exit(0); }
// --incident is repeatable, like --paths: every one named is checked (0.1.8 checked only the first)
const ids = args.filter((a, i) => args[i - 1] === '--incident');
const unknownId = ids.find((id) => !incidents.some((i) => i.id === id));
if (unknownId !== undefined) { console.error(`unknown incident "${clean(unknownId)}" (try --list)`); process.exit(2); }
const chosen = (ids.length ? incidents.filter((i) => ids.includes(i.id)) : incidents)
  // apple-parity incidents (Apple's build does not carry an upstream fix) are below the normal bar and gated:
  // only with --apple-parity, or when named with --incident. The main scan stays as it was.
  .filter((i) => i.type !== 'apple-parity' || flag('--apple-parity') || ids.includes(i.id));

const json = flag('--json');
// absolute before anything runs: programs run from /, where a relative folder would mean something else
// Whose files to look at: under sudo (which Wardlatch's own messages suggest for folders it can't open), the person who
// ran sudo, not root. $HOME is root's there, and every default folder below pointed at root's empty home.
// A sudo user whose home isn't in the usual place leaves root's home searched: said in an UNKNOWN row per incident.
let sudoHomeMissing = '';
const HOME = (() => {
  const u = process.env.SUDO_USER;
  // root running sudo (SUDO_USER=root) is root's own home
  if (u && u !== 'root' && process.getuid?.() === 0) {
    // a name with a slash or .. can't be a home folder's name (a directory user can be ada@corp.example)
    const h = /^[\w.@-]+$/.test(u) && !u.includes('..') ? (platform() === 'darwin' ? `/Users/${u}` : `/home/${u}`) : '';
    if (h && pathState(h) === 'dir') return h;
    sudoHomeMissing = `run under sudo by ${u}, whose home folder was not found${h ? ` at ${h}` : ''}: root's home (${homedir()}) was searched instead. Run Wardlatch without sudo, or pass --paths`;
  }
  return homedir();
})();
// every module that resolves ~ (os.homedir() reads $HOME) then searches the same home: under sudo, the person's
process.env.HOME = HOME;
// DECIDED (the owner, 10 Dec 2026; open since 31 Oct): the --notebook decisions, each the answer that was recommended
// and built here, kept in this one place so each is one value to change.
//   warningStatus: the status of a "the notebook recorded it fixed, and it is not now" row. 'REVIEW' never changes the
//     exit code; 'EXPOSED' would make it 1, and a forged notebook could then fail a pipeline. Decided: 'REVIEW'.
//   defaultFile: the notebook used when --notebook is not given. null: none, so it is off unless given, and has no
//     default place. Decided: null.
//   asRoot: whether a run as root (under sudo, say) reads and writes a notebook. Decided: false. As root the write
//     is root's, into a folder the person's account can change: between the read and the rename, a program running as
//     them can swap a folder on the path for a link, and the rename then lands where it points, over a root-owned file
//     of that name (measured as one user, 31 Oct 2026). Node has no openat() to rule that out.
const NOTEBOOK_DECIDED = Object.freeze({ warningStatus: 'REVIEW', defaultFile: null, asRoot: false });
// The notebook, when asked for (lib/notebook.mjs): absolute, ~ meaning the same home as everywhere else here
const notebookArg = notebookArgs.length ? notebookArgs[0] : NOTEBOOK_DECIDED.defaultFile;
const NOTEBOOK = notebookArg === null ? null : resolve(notebookArg.replace(/^~(?=$|\/)/, HOME));
// run as root, no notebook is read or written (NOTEBOOK_DECIDED.asRoot); only the notebook asks for the effective
// user, and only this is read when NOTEBOOK is set
const NOTEBOOK_AS_ROOT = !NOTEBOOK_DECIDED.asRoot && process.geteuid?.() === 0;
const explicitPaths = args.includes('--paths');
const roots = []; args.forEach((a, i) => { if (a === '--paths') roots.push(resolve(args[i + 1].replace(/^~/, HOME))); });
if (!roots.length) { for (const d of ['Development', 'code', 'src', 'projects', 'Projects', 'dev', 'work', 'Sites']) roots.push(join(HOME, d)); roots.push('/var/www', '/srv/www', '/Library/WebServer/Documents'); }
// which of them exist and can be searched; one that exists but can't be opened is a gap, reported per check
const searchable = roots.filter((r) => pathState(r) === 'dir');
const lockedRoots = roots.filter((r) => pathState(r) === 'denied');
// a folder given with --paths that isn't there, or isn't a folder (a file, a FIFO), was not searched: an UNKNOWN row of
// its own, even beside others that are
const missingRoots = explicitPaths ? roots.filter((r) => ['gone', 'file', 'other'].includes(pathState(r))) : [];

const tty = process.stdout.isTTY && !json;
const c = (code, s) => (tty ? `\x1b[${code}m${clean(s)}\x1b[0m` : clean(s));
const STATUS = { SAFE: c('32', 'SAFE   '), EXPOSED: c('31;1', 'EXPOSED'), UNKNOWN: c('33', 'UNKNOWN'), REVIEW: c('33', 'REVIEW ') };
const short = (p) => p.replace(HOME, '~');
// an EXPOSED line sets the exit code as it is printed, so a crash after it can't turn it into "could not be tested"
// release/0.1.19-candidate (the machine-speed moves): under every EXPOSED line, how long the incident's fix has been
// public, from its fixPublished date and the same "today" as every other date check (lib/clock.mjs). The incident
// loop sets fixAgeNow for the incident it is running; --json carries the same as fixAgeDays on each EXPOSED row.
let fixAgeNow = null;
const TODAY = effectiveNow();
// An incident's lines are HELD until its rows have passed the receipt check (finish(), below), so a SAFE line whose
// receipt fails is printed as the UNKNOWN it is, and never printed and then withdrawn (up to 1.0.0 a correction line
// followed it: R5, Docker Desktop, 10 Dec 2026). The exit code is still set the moment an EXPOSED line is made, and a
// crash prints what is held first (lib/crash.mjs beforeExit), so neither the exit code nor a found line is lost.
let held = null;
const out = (line) => { if (held) held.push(line); else console.log(line); };
const statusLine = (status, what, extra) => `${STATUS[status]}  ${clean(what)}${extra}`;
const print = (status, what, extra = '') => {
  if (status === 'EXPOSED') process.exitCode = 1;
  if (json) return;
  if (held) held.push({ status, what, extra }); else console.log(statusLine(status, what, extra));
  if (status === 'EXPOSED' && fixAgeNow) out(c('31', `         ${clean(fixAgeNow.text)}`));
};
const note = (code, text) => { if (!json) out(c(code, `         ${text}`)); };
const release = () => { const h = held ?? []; held = null; for (const l of h) console.log(typeof l === 'string' ? l : statusLine(l.status, l.what, l.extra)); };
setBeforeExit(release);
/** The end of one incident: its rows' receipts are checked, a SAFE line whose row fails is turned into that row's
 *  UNKNOWN in place, and the lines are printed. The k-th status line is the k-th row (contract R5 holds the counts;
 *  nothing promises the order, so it is compared: where the two sequences differ the old correction line is printed
 *  instead, and nothing is ever hidden. */
const finish = (results) => {
  const lines = (held ?? []).filter((l) => typeof l !== 'string');
  const before = results.map((r) => r.status);
  const gone = withdrawUnreceipted(results);
  if (gone.length && held && `${lines.map((l) => l.status)}` === `${before}`) {
    for (const r of gone) {
      const l = lines[results.indexOf(r)];
      l.status = 'UNKNOWN';
      held.splice(held.indexOf(l) + 1, 0, c('33', `         ${r.reason}`));
    }
  } else for (const r of gone) { print('UNKNOWN', `the SAFE line for ${r.kind} above is withdrawn`); note('33', r.reason); }
  release();
  all.push(...results);
};

// --reach (lib/reach.mjs, docs/REACH.md): a mode of its own, like --list. It runs instead of the incident checks, never
// beside them, so nothing it finds can add to, change or soften a SAFE, EXPOSED or UNKNOWN line, and it exits 0 whatever
// it finds: a "reachable" or a "could not tell" is a REVIEW line. Only a crash (exit 2, lib/crash.mjs) or a wrong
// option (exit 2, here) leaves another code. Any option but --json beside it is refused, not ignored.
if (flag('--reach')) {
  const beside = args.filter((a) => a !== '--reach' && a !== '--json');
  if (beside.length) { console.error('--reach runs on its own, with --json if wanted: it is not an incident check (try --help)'); process.exit(2); }
  const reach = measureReach({ home: HOME });
  // under sudo by someone whose home was not found, the home measured is root's: said in fixed words, with no name or path
  const rootsHome = sudoHomeMissing ? 'Run under sudo, and the home folder of the person who ran it was not found: the places below are in root\'s home folder.' : '';
  const text = json ? escapeJsonHidden(JSON.stringify({ ...reachJson(reach, VERSION), ...(rootsHome ? { note: rootsHome } : {}) }, null, 1))
    : [`wardlatch ${VERSION}`, ...(rootsHome ? [c('33', rootsHome)] : []),
      ...reachLines(reach).map((l) => (l.text === '' ? '' : `${l.review ? `${STATUS.REVIEW}  ` : l.row ? '         ' : ''}${c(l.tone === 'dim' ? '2' : l.tone === 'head' ? '1' : '0', l.text)}`))].join('\n');
  // the whole text is written before the process ends (a pipe may take it in pieces)
  await new Promise((done) => { process.stdout.write(`${text}\n`, done); });
  process.exit(0);
}
// what lib/macos.mjs appleNote() said on a Mac, for --json: a note, not a result
let appleSaid = null;
const all = [];
// SAFE needs a receipt (lib/report.mjs). Every summary all-clear goes through here: it is a result row too (0.1.8
// printed it but left it out of --json, so a reader couldn't tell "clean" from "not checked"), it names what it
// searched, and when nothing could be searched it is UNKNOWN instead (a typo in --paths, a different HOME under sudo).
// With no --paths and none of the usual folders there (a fresh server, a CI runner), there is nothing of the kind to look
// in: SAFE, and the receipt lists the folders looked for (owner, 22 Oct; 0.1.9's first cut said UNKNOWN, exit 2, and
// whether a machine passed depended on whether an empty ~/Development happened to exist).
// safe() withdraws a receipt that does not hold and says which entry failed, so the reason it hands back is printed,
// not the all-clear's own words: an UNKNOWN line must never read like a clean one (lib/report.mjs).
// (Up to owner decision #33, 31 Oct 2026, folders a service owns that the run could not open were "stated gaps": a REVIEW
// line beside the all-clear, which kept the exit code at 0 and carried their count in its receipt. Every folder the run
// could not open is now UNKNOWN, so an all-clear never sits beside one, and there is no count to carry.)
// `notSearched`: the folder names the walk behind this all-clear never enters (each walker's NOT_WALKED, and macOS's own
// Library). They are part of the receipt: up to this fix node_modules, .git, .venv and venv hid whole trees with no
// word, while docs/ARCHITECTURE.md said no name decides a walk (WV-4). The two sentences that are not names (a venv's
// own package folders; a repository inside another, which the repository walk stops before) are said after them.
const LIBRARY = 'macOS\'s own Library';
// What macOS kept to itself: how much was left unsearched, where the disk says, and what would search it.
const keptSaid = (kept) => {
  const named = kept.map((p) => { const n = entriesByMetadata(p); return n === null ? short(p) : `${short(p)} (${n} item${n === 1 ? '' : 's'})`; });
  const trash = kept.some((p) => basename(p) === '.Trash');
  return `macOS keeps ${named.join(', ')} to itself, so ${kept.length === 1 ? 'it was' : 'they were'} not searched: give this terminal Full Disk Access and run again to search ${kept.length === 1 ? 'it' : 'them'}${trash ? ', or empty the Trash' : ''}`;
};
const namesSaid = (names) => {
  const said = names.filter((x) => x.startsWith('macOS keeps'));
  const n = names.filter((x) => x !== LIBRARY && x !== VENV_PACKAGES_SAID && x !== NESTED_SAID && !said.includes(x));
  return `folders named ${n.length > 1 ? `${n.slice(0, -1).join(', ')} or ${n.at(-1)}` : n[0]}, and ${LIBRARY} folders, are not searched${names.includes(VENV_PACKAGES_SAID) ? `; ${VENV_PACKAGES_SAID} are checked with the environment, not searched for other environments` : ''}${names.includes(NESTED_SAID) ? `; ${NESTED_SAID} is not looked for: pass --paths with it to include it` : ''}${said.length ? `; ${said[0]}` : ''}`;
};
// They are said on the line under the all-clear, so its own sentence stays the one a reader (and a script) knows.
// `asked`: { why } for a check that doesn't search the --paths folders at all. The person named those folders, and up
// to this fix nothing said what became of them, so a reader couldn't tell a folder searched and clean from one that
// played no part (AUDIT-11). They can't go in the receipt: nothing opened them, and a receipt names what was looked at
// (lib/report.mjs). They go in the sentence under the all-clear, and in `pathsNotSearched` for --json.
const pathsSaid = (list, why) => `${list.length === 1 ? 'the folder' : `the ${list.length} folders`} given with --paths ${list.length === 1 ? 'was' : 'were'} not searched (${list.slice(0, 3).map(short).join(', ')}${list.length > 3 ? `, and ${list.length - 3} more` : ''}): ${why}`;

function allClear(results, inc, kind, text, searched, notSearched, asked) {
  const askedPaths = asked && explicitPaths ? roots.filter((r) => !missingRoots.includes(r)) : [];
  if (searched.length) {
    const row = { incident: inc.id, kind, ...safe(searched, { reason: text, ...(notSearched?.length ? { notSearched } : {}), ...(askedPaths.length ? { pathsNotSearched: askedPaths } : {}) }) };
    results.push(row); print(row.status, row.reason);
    if (row.status === 'SAFE' && askedPaths.length) note('2', pathsSaid(askedPaths, asked.why));
    if (row.status === 'SAFE' && notSearched?.length) note('2', namesSaid(notSearched));
    return;
  }
  // Nothing was opened, yet folders are there: whatever stopped this check, it was not missing folders, and a SAFE here
  // would have no evidence behind it. Up to 1.2.0 this printed SAFE "none of the usual folders exist here" with the
  // folders on disk (the image-only checks: TeamCity and Kestra, with Docker stopped or --no-containers).
  const here = roots.filter((r) => !['gone', 'file', 'other'].includes(pathState(r)));
  if (here.length) {
    const reason = 'nothing this check reads could be looked at, so it says nothing about this machine';
    results.push({ incident: inc.id, kind, status: 'UNKNOWN', reason }); print('UNKNOWN', reason); return;
  }
  if (!explicitPaths) {
    const reason = `none of the usual folders exist here (${roots.map(short).join(', ')}), so there was nothing to search: pass --paths for a folder elsewhere`;
    // nothing was opened, because none of these folders is there: "I looked for it and it was not there" is evidence of
    // absence, which a reader checks by looking for it too — not a place, so it is declared (lib/report.mjs saw())
    const row = { incident: inc.id, kind, ...safe(roots.map((r) => saw(`looked for ${r}`)), { reason }) }; results.push(row); print(row.status, row.reason); return;
  }
  const reason = `none of the folders given with --paths exist (${roots.map(short).join(', ')}), so nothing was searched`;
  results.push({ incident: inc.id, kind, status: 'UNKNOWN', reason });
  print('UNKNOWN', reason);
}
// The machine's own runtime rows, counted by name (an allowlist: any other kind of row, a skipped-folders line, a
// container, must never stand in for them)
const RUNTIME_KINDS = ['node', 'curl', 'python', 'macos-system'];
const hostRowsOf = (results) => results.filter((r) => RUNTIME_KINDS.includes(r.kind)).length;
// rows that count for a summary line: a skipped-folders line is information beside it, never instead of it (no row has
// been 'skipped' since decision #33: the service-folders row that replaced it is UNKNOWN, and counts)
const counted = (results) => results.filter((r) => r.kind !== 'skipped');
// Later copies on PATH that are scripts, and so were not run (lib/binaries.mjs copiesToRun): UNKNOWN, in --json too, so
// a reader can tell a copy went unchecked, and so the exit code says 2 rather than 0.
//
// DECIDED 28 Oct 2026 (audit F6, owner's call), previously an open question. The audit reproduced it: a fixed php first
// on PATH and a vulnerable one second behind a wrapper script printed "SAFE php 8.5.12" and exited 0 with 8.3.6
// installed. Both sides were real. Against: a later copy is SHADOWED, the first is what runs, and UNKNOWN exits 2 on
// any machine with a wrapper script behind a real binary. For: shadowed is not uninstalled, PATH differs under cron, a
// service and CI, and this is the same ignorance lib/binaries.mjs:187 already calls UNKNOWN when the program IS run and
// will not say its version. The iron law settles it — not having looked is UNKNOWN, never SAFE — and the cost of being
// wrong is asymmetric: a needless exit 2 is an inconvenience, a SAFE over an installed vulnerable copy is the failure
// this tool exists to prevent. The verdict must not depend on PATH order while the same two programs are installed.
// test/contract-0.1.9.test.mjs R6 pinned the old behaviour and was changed with this.
function notRunRow(results, inc, what, paths) {
  if (!paths.length) return;
  const reason = `${what}: ${paths.length === 1 ? 'a later copy' : 'later copies'} on PATH ${paths.length === 1 ? 'is a script' : 'are scripts'}, not ${paths.length === 1 ? 'a program' : 'programs'}, so Wardlatch did not run ${paths.length === 1 ? 'it' : 'them'} and ${paths.length === 1 ? 'its' : 'their'} version was not checked: ${paths.map(short).join(', ')}`;
  results.push({ incident: inc.id, kind: 'not-run', status: 'UNKNOWN', paths, reason });
  print('UNKNOWN', 'copies on PATH not run'); note('2', reason);
}

// Folders that couldn't be opened: the one rule for every check (owner, 22 Oct 2026). Every source of them comes here.
//   - a searched root (a --paths folder, or a usual folder that exists) that can't be opened: UNKNOWN;
//   - `found`: something already found whose own folders can't be read (a virtual environment's lib): UNKNOWN;
//   - a folder below a root, owned by a person (this user, or a login account), could hold that person's projects or
//     sites: UNKNOWN, a row each; owned by a service (root, a database, a container, certbot): UNKNOWN too, grouped in
//     one row per check that lists them (owner decision #33, 31 Oct 2026, "UNKNOWN too"; lib/owners.mjs says which is
//     which). From 22 Oct to that decision the service's folders were one REVIEW line beside SAFE, exit 0: measured on
//     /private/var/spool, 15 folders root and _postfix own read SAFE, exit 0. The person's are a row each because each
//     may be a project of theirs; the service's are one row because a server has dozens, and one line says it as truly.
//   - `review`: folders a check knows to be private by their place (a locked dot-folder under a web root: www-data's
//     .ssh), in the same grouped row whoever owns them.
//   - a folder that refuses with EPERM, whoever owns it: UNKNOWN, always (owner decision #32, 31 Oct 2026: "Yes,
//     UNKNOWN"). From 4209d15 to this fix it was a "stated gap" in the REVIEW line beside SAFE, exit 0, on the claim
//     that EPERM was macOS's privacy protection and could not be forged without root. An unprivileged sandbox
//     (sandbox-exec, the kind coding agents run tools in) gives exactly that EPERM, and a venv holding the LiteLLM
//     stealer inside such a folder read SAFE, exit 0, where it is EXPOSED ×2, exit 1. Its row says the errno, the mode
//     and the owner, and never claims to know which mechanism refused (lib/files.mjs mandatoryRefusal()).
// Up to e0e1c35 every locked folder was UNKNOWN, and any server with docker or certbot exited 2.
// A --paths folder that isn't there is UNKNOWN on every check, including those that don't search the folders: the
// person named it, and a typo that exits 0 is one nobody sees. A folder that IS there and plays no part is not a gap:
// allClear() names it instead.
// `deep`: the folders the walk's depth cap stopped at with more below them, `levels` that cap: one UNKNOWN row. Up to this
// fix the caps were silent, and a site one level past one read SAFE with no row (WV-7).
function gaps(results, inc, kind, dirs, { found = [], review = [], links = [], deep = [], levels } = {}) {
  for (const d of missingRoots) {
    const reason = `given with --paths, but ${pathState(d) === 'gone' ? 'not there' : 'not a folder'}, so it was not searched`;
    results.push({ incident: inc.id, kind, status: 'UNKNOWN', path: d, reason });
    print('UNKNOWN', short(d)); note('33', reason);
  }
  // on macOS a folder can be closed by privacy protection (Desktop, Documents, Downloads, iCloud), which sudo doesn't open
  const how = platform() === 'darwin' ? 'run Wardlatch with sudo if it belongs to another user, or allow your terminal Full Disk Access (System Settings → Privacy & Security) if macOS is protecting it' : 'run Wardlatch with sudo to include it';
  const unknown = (d, reason, extra = {}) => { results.push({ incident: inc.id, kind, status: 'UNKNOWN', path: d, ...extra, reason }); print('UNKNOWN', short(d)); note('33', reason); };
  // BASIS, per folder: the errno and the mode, so a reader can check the claim with one `ls -ld`
  const basisOf = (d, code) => {
    const st = statBits(d);
    const mode = st ? `mode 0${st.mode.toString(8).padStart(3, '0')}` : 'mode unknown';
    const owner = st && st.uid === process.getuid?.() ? 'owner you' : `owner ${ownerName(d)}`;
    return { code: code ?? 'readable now', basis: `${code ?? 'readable now'}, ${mode}, ${owner}` };
  };
  // An EPERM is UNKNOWN whoever owns the folder (owner decision #32). What the row says is true on every platform: the
  // system refused, with the basis; on macOS privacy protection is a common cause and Full Disk Access may lift it,
  // but a sandbox around this run refuses the same way, so the row never says which it was. The same words as every
  // other row about an EPERM (lib/files.mjs epermCauses()).
  const MAYBE = epermCauses();
  // → { reason, extra } for the errnos that are UNKNOWN whoever owns the folder, with what is true of each; else null.
  // EPERM: owner decision #32. ENAMETOOLONG: the folder is there (the walk listed its name) and its full path is longer
  // than the system takes, so no one opens it by that path; up to this fix it read as "not there" (WV-6).
  const refusal = (d, code, lead) => {
    if (code === 'ENAMETOOLONG') return { extra: { code }, reason: `${lead}: its full path is longer than this system lets a program open (ENAMETOOLONG, ${Buffer.byteLength(d)} bytes), so it could not be read` };
    if (code !== 'EPERM') return null;
    const b = basisOf(d, code);
    return { extra: { code: b.code, basis: b.basis }, reason: `${lead}: the system refused it (${b.basis})${mandatoryRefusal(d, code) ? ', although its permission bits would let this run in' : ''}. ${MAYBE}` };
  };
  const cannot = (d, lead) => {
    const r = refusal(d, denialCode(d), lead);
    if (r) { unknown(d, r.reason, r.extra); return; }
    unknown(d, `${lead}: ${how}`);
  };
  const skipped = [], why = new Map();   // the stated gaps, and the errno each was judged on
  for (const d of [...new Set(found)]) cannot(d, 'found, but could not be read, so it was not checked');
  // A link to a folder somewhere else is not followed: a link can point into a loop, or outside what was asked for. Up
  // to this fix a walker stepped over one in silence, so a site, a virtual environment or a repository behind a link
  // was never looked at and the run still read SAFE — the receipt named the folders it did open, and every one of them
  // was true. "I chose not to look" now lands where "I could not look" already did.
  // (a link whose target the same walk listed never reaches here: lib/files.mjs unwalkedLinks)
  for (const d of [...new Set(links)].filter((x) => !found.includes(x))) {
    // the installs check reads a linked venv's own package folders through the link (lib/installs.mjs), and says so
    if (kind === 'install' && pathState(join(d, 'pyvenv.cfg')) === 'file') unknown(d, 'is a link to a virtual environment somewhere else: its own packages were checked through it, and nothing else in it was searched, since links are not followed: pass --paths with the folder it points to, to include it');
    // a target this run can't reach may not be a folder at all, and --paths would meet the same refusal (seat 8)
    else if (pathState(d) === 'denied') unknown(d, 'is a link this run could not follow to its end, so what it leads to was not looked at');
    else unknown(d, 'is a link to a folder somewhere else, so it was not followed: pass --paths with the folder it points to, to include it');
  }
  const past = [...new Set(deep)];
  if (past.length) {
    const one = past.length === 1;
    const reason = `${past.length} folder${one ? ' is' : 's are'} deeper than this check walks (${levels ?? 'the'} levels below the folders searched), so ${one ? 'it was' : 'they were'} not searched: ${past.slice(0, 3).map(short).join(', ')}${past.length > 3 ? `, and ${past.length - 3} more` : ''}. Pass --paths with a folder nearer to ${one ? 'it' : 'them'} to include ${one ? 'it' : 'them'}`;
    results.push({ incident: inc.id, kind, status: 'UNKNOWN', what: 'depth limit', paths: past, reason });
    print('UNKNOWN', `${past.length} folder${one ? '' : 's'} past the depth limit`); note('33', reason);
  }
  // a searched root itself (a --paths folder, or /var/www) that can't be opened is always UNKNOWN: it was asked for
  for (const d of [...new Set(dirs)].filter((x) => !found.includes(x))) {
    // A root is NEVER a stated gap, whatever the errno: the person asked about it by name, and the only honest answer
    // to "is this folder clean?" that could not be opened is "I do not know" (test/release-0.1.9.test.mjs:260).
    // the errno is read ONCE per folder and carried: reading it again for the basis below could disagree with the
    // channel it decided, and a row whose stated basis contradicts its own placement is worse than no basis at all
    const code = denialCode(d);
    // EPERM (owner decision #32) or a path too long to open: UNKNOWN, whoever owns it and whether or not it was asked for
    const special = refusal(d, code, 'could not be opened, so it was not searched');
    if (special) { unknown(d, special.reason, special.extra); continue; }
    if (lockedRoots.includes(d) || roots.includes(d)) { unknown(d, `could not be opened, so it was not searched: ${how}`); continue; }
    if (ownedByPerson(d, kind)) { unknown(d, `could not be opened, so it was not searched: ${how}`); continue; }
    skipped.push(d); why.set(d, code);
  }
  for (const d of review) {
    if (skipped.includes(d)) continue;
    const code = denialCode(d);
    const special = refusal(d, code, 'could not be opened, so it was not searched');
    if (special) { unknown(d, special.reason, special.extra); continue; }
    skipped.push(d); why.set(d, code);
  }
  if (skipped.length) {
    // Owner decision #33: could-not-be-tested, exit 2, in ONE row for them all, with the basis per folder (the errno, the
    // mode, the owner) so a reader can check each with one `ls -ld`. Only a service's folders, or ones private by their
    // place, reach here (never an EPERM: decision #32). The row is the check's own kind, so it counts as a result: an
    // all-clear is never printed beside it, as it is never printed beside a person's folder that could not be opened.
    const SUDO = 'run with `sudo` to include it';
    const folders = skipped.map((d) => { const b = basisOf(d, why.get(d) ?? null); return { path: d, code: b.code, basis: b.basis, remedy: SUDO }; });
    const say = (list) => list.slice(0, 8).map((f) => `${short(f.path)} (${f.basis})`).join(', ') + (list.length > 8 ? `, and ${list.length - 8} more` : '');
    const one = folders.length === 1;
    const reason = `${folders.length} folder${one ? '' : 's'} owned by service accounts, or private by ${one ? 'its' : 'their'} place, could not be opened, so ${one ? 'it was' : 'they were'} not searched: ${say(folders)}. Run Wardlatch with sudo to include ${one ? 'it' : 'them'}`;
    results.push({ incident: inc.id, kind, status: 'UNKNOWN', what: 'service folders', paths: skipped, folders, reason });
    print('UNKNOWN', `${folders.length} folder${one ? '' : 's'} owned by service accounts, not searched`); note('33', reason);
  }
}

// NODE_OPTIONS words a probe doesn't need to measure trust, and that change no trust: memory, warnings, traces
// (Node takes either spelling of a name, --max_old_space_size too)
const BENIGN_NODE_OPTION_RE = /^--(?:max-old-space-size|max-semi-space-size|max-http-header-size|stack-size|stack-trace-limit|no-warnings|no-deprecation|enable-source-maps|trace-warnings|trace-deprecation|trace-uncaught|unhandled-rejections|dns-result-order|openssl-legacy-provider|disable-warning|experimental-vm-modules)(?:=[\w.-]*)?$/;
const benignNodeOption = (w) => { const i = w.indexOf('='); return BENIGN_NODE_OPTION_RE.test((i < 0 ? w : w.slice(0, i)).replace(/_/g, '-') + (i < 0 ? '' : w.slice(i))); };
// A DOCKER_HOST or the like that isn't followed (lib/containers.mjs engineHost(): anything but a local socket the person
// or root owns): the engine it names was not checked, whatever answers locally. Every check that asks an engine (running
// containers, local images) says so in an UNKNOWN row.
// (a local socket DOCKER_HOST names is followed: lib/containers.mjs engineHost(); the row appears only when an engine is
// installed, since without one there is nothing it could have named to check)
const hostVars = engineHost().refused;
function hostVarsRow(results, inc, what) {
  if (!hostVars.length || flag('--no-containers') || !['docker', 'podman'].some((e) => findOnPath(e))) return;
  const reason = `${hostVars.join(', ')} ${hostVars.length === 1 ? 'is' : 'are'} set, and not followed (whoever starts Wardlatch can point ${hostVars.length === 1 ? 'it' : 'them'} at any host): the ${what} there were not checked. Select the engine with \`docker context use\` instead, or pass --no-containers`;
  results.push({ incident: inc.id, kind: 'containers', engine: hostVars.join(','), status: 'UNKNOWN', reason });
  print('UNKNOWN', `${what} named by the environment`); note('33', reason);
}

if (!json) {
  console.log(`${c('1', 'Wardlatch')} ${clean(VERSION)} · ${chosen.length} incident${chosen.length > 1 ? 's' : ''} · runs locally, sends nothing but test connections, changes nothing`);
  // the one exception to the line above, said on the line below it, in the run that makes it (as root, there is none)
  if (NOTEBOOK) console.log(c('2', NOTEBOOK_AS_ROOT ? `--notebook: run as root, this run neither reads nor writes ${short(NOTEBOOK)}. It writes nothing.` : `--notebook: this run reads, and may update, one file of its own, ${short(NOTEBOOK)}. To update it, it writes a new file beside it and renames that over it (a run killed in between can leave the new file behind). It writes nothing else.`));
}

for (const inc of chosen) {
  fixAgeNow = fixAge(inc.fixPublished, TODAY);
  if (!json) console.log(`\n${c('1', inc.title)} ${c('2', `(${inc.date})`)}`);
  // CISA's KEV rows the incident file carries (lib/kev.mjs): copied from the catalog before release, never fetched here
  if (!json) for (const line of kevLines(inc)) console.log(c('33', clean(line)));
  const results = [];
  held = json ? null : [];
  // only where the home folder is read: the trust check (the probes' ~/.curlrc, the go env file, the engine's config),
  // installs and headers always; the folder checks only when their usual folders, in the home, are the ones searched;
  // never the version checks, which read PATH
  const readsHome = ['trust', 'installs', 'bundled', 'headers', 'iocs', 'claudecode'].includes(inc.type) || (['workflows', 'secrets', 'wordpress', 'wordpress-core', 'lockfiles'].includes(inc.type) && !explicitPaths);
  if (sudoHomeMissing && readsHome) { results.push({ incident: inc.id, kind: 'home', status: 'UNKNOWN', reason: sudoHomeMissing }); print('UNKNOWN', 'home folder'); note('33', sudoHomeMissing); }
  // Windows is not supported yet: the program checks look only for macOS and Linux names (no .exe), so on Windows they
  // would read SAFE without having looked. Say so instead (README). A malware's temp-folder trace still counts: the
  // temp directory is read on Windows too.
  if (platform() === 'win32' && inc.type === 'binaries') {
    let traced = 0;
    for (const rule of inc.binaries) {
      const t = rule.tmpTrace ? tmpTraces(rule.tmpTrace) : [];
      if (!t.length) continue;
      traced++;
      results.push({ incident: inc.id, kind: 'binary', binary: rule.binary, status: 'EXPOSED', bin: t[0], version: '', reason: `the malware ran on this machine: it left ${t.join(', ')}`, fix: rule.fix });
      print('EXPOSED', `${rule.binary}  ${short(t[0])}`); note('31', `the malware ran on this machine: it left ${t.join(', ')}`); note('2', `fix: ${rule.fix}`);
    }
    if (traced < inc.binaries.length) {
      results.push({ incident: inc.id, kind: 'binary', status: 'UNKNOWN', reason: 'not checked on Windows yet (Windows is not supported)' });
      print('UNKNOWN', 'not checked on Windows yet'); note('33', 'this check looks only in macOS and Linux locations; Windows is not supported yet');
    }
    finish(results); if (!json) console.log(c('2', `Source: ${inc.advisory}`)); continue;
  }
  // installed software and bundled decoders are looked for only in macOS and Linux places (no Windows Python folders,
  // install paths or DLL names)
  if (platform() === 'win32' && ['installs', 'bundled', 'iocs', 'claudecode'].includes(inc.type)) {
    results.push({ incident: inc.id, kind: 'install', status: 'UNKNOWN', reason: 'not checked on Windows yet (Windows is not supported)' });
    print('UNKNOWN', 'not checked on Windows yet'); note('33', 'this check looks only in macOS and Linux locations; Windows is not supported yet');
    finish(results); if (!json) console.log(c('2', `Source: ${inc.advisory}`)); continue;
  }

  if (inc.type === 'trust') {
    if (!json) out(c('2', `Asks each runtime to connect to ${inc.canaries.length} test hosts signed with the compromised keys.`));
    // On a Mac the macOS version chooses between the fix texts for the built-in curl (lib/macos.mjs): Apple's update to
    // 27.2.1, 26.7.3 or 15.8.3 is the fix for /etc/ssl/cert.pem from 9 Nov 2026. It never changes a status.
    // a beta is labelled with its build, which appleFixState can't place: never "fixed" by its number (review B2)
    const macos = platform() === 'darwin' && inc.appleFix ? appleVersionLabel(readMacosRelease()) : '';
    const fixFor = (rt) => trustFix(inc, rt, { os: platform(), macos });
    // a test host counts as up only when it presents the compromised chain's issuer: a TLS-inspecting firewall or a DNS
    // filter answering in its place would otherwise make every refusal look like the runtime's own (0.1.4 to 0.1.8)
    const issuerOk = (issuer) => !inc.canaryIssuer || new RegExp(inc.canaryIssuer).test(issuer);
    const canaries = await Promise.all(inc.canaries.map(async (id) => {
      const host = inc.canaryHost.replace('{id}', id);
      const r = await reachable(host);
      // which distrusted root this host's chain ends at: a runtime is only SAFE when each root had a host to test
      const g = inc.canaryRoots?.find((x) => x.canaries.includes(id));
      return { id, host, url: `https://${host}/`, root: g?.root, pem: g?.pem ? join(LIB, 'incidents', g.pem) : undefined, up: r.up && issuerOk(r.issuer), impostor: r.up && !issuerOk(r.issuer) ? r.issuer : '' };
    }));
    // the probes get only what changes trust or the route to a host (lib/run.mjs); say what of the person's own
    // settings they did not get, since a probe without it can measure less trust than the person's programs have
    // An UNKNOWN row (in --json too), not only a note: a CA added through NODE_OPTIONS --require (mac-ca, syswide-cas)
    // is trust the person's Node has and the probe doesn't, and d59e114 read SAFE, exit 0 with one in place.
    const notPassed = [
      ...(droppedNodeOptions().filter((w) => !benignNodeOption(w)).length ? [`NODE_OPTIONS (${droppedNodeOptions().join(' ').slice(0, 120)})`] : []),
      ...(process.env.OPENSSL_CONF ? ['OPENSSL_CONF'] : []),
    ];
    if (notPassed.length) {
      const reason = `${notPassed.join(', ')}: set in this environment and not given to the probes, since ${notPassed.length === 1 ? 'it' : 'they'} can load code or point a program at files the caller chose. Trust added that way was not tested`;
      results.push({ incident: inc.id, kind: 'environment', status: 'UNKNOWN', reason });
      print('UNKNOWN', 'settings not given to the probes'); note('33', reason);
    }
    const impostors = canaries.filter((x) => x.impostor);
    if (impostors.length) note('33', `${impostors.length} test host${impostors.length === 1 ? '' : 's'} answered with a certificate from "${impostors[0].impostor}", not the compromised chain: something on this network (a TLS-inspecting firewall, a DNS filter) is in the way, and those hosts were not used`);
    const rootsPem = join(LIB, 'incidents', inc.rootsPem);
    const deniedVenvs = [...lockedRoots], foundUnread = [], notRun = [], untested = [], links = [], deep = [];
    for (const rt of discover({ roots: searchable, denied: deniedVenvs, found: foundUnread, notRun, untested, links, deep })) {
      // on a release where Apple says the built-in tools block the 12 certificates themselves, the file they read stands
      // in for the forced-roots control (lib/probe.mjs fileVerdict); settings that point them elsewhere keep it UNKNOWN
      const certsList = listDir('/etc/ssl/certs');
      const { fileCheck, skipped } = appleFileCheck(inc, rt, { os: platform(), macos, env: process.env, home: homedir(), exists: (f) => pathState(f) === 'file', certsDir: certsList.gone ? 0 : certsList.entries ? certsList.entries.length : -1 });
      const r = await check(rt, canaries, { rootsPem, controlUrl: inc.advisory, fileCheck, bundleCheck: { inc, negativeCa: join(LIB, 'negative-control.pem') }, systemNote: inc.systemSafeNote });
      const row = { incident: inc.id, ...rt, ...r, fix: r.status === 'EXPOSED' ? fixFor(rt) : undefined };
      results.push(row);
      const what = rt.label ? `${rt.label} ${rt.version}` : `${rt.kind} ${rt.version}  ${short(rt.bin)}${rt.env ? `  (${short(rt.env)})` : ''}`;
      print(r.status, what, r.status === 'EXPOSED' ? c('31', r.heldRoots ? `  holds ${r.heldRoots.join(', ')}` : `  trusts ${r.trusted.length}/${r.tested}`) : '');
      // why the built-in tools' control may fail on a release Apple says blocks the certificates in them (a note); the
      // reason then doesn't say the error was not a block, which nobody has measured there
      const why = appleUnknownNote(inc, rt, r, { os: platform(), macos });
      if (why) { r.reason = r.reason.split("a certificate error that is not the runtime's block of these keys").join("a certificate error, which on this release may be Apple's own block (see below)"); row.reason = r.reason; }
      if (r.status === 'UNKNOWN') note('33', r.reason);
      if (why) { note('2', why); row.appleNote = why; }
      if (skipped && r.status === 'UNKNOWN') { note('2', skipped); row.fileCheckSkipped = skipped; }
      if (r.note) note('2', r.note);
      if (row.fix) note('2', `fix: ${row.fix}`);
    }
    // A note, never a row: what Apple says of this Mac's release, and the three other roots Apple's update removes.
    if (platform() === 'darwin' && inc.appleFix) {
      // a note must never cost a row: anything it throws becomes a line saying the note could not be made
      let notes;
      try {
        // every cert.pem.* beside it, whatever made it (the Mac fix's dated .bak, the advisory's .bak, Apple's .orig, a
        // .bak.1 from a second run): read, never changed; the note names the ones that still hold a withdrawn root
        const etc = listDir('/etc/ssl');
        const backups = (etc.entries ?? []).map((e) => e.name).filter((n) => n.startsWith('cert.pem.')).sort().map((n) => ({ file: `/etc/ssl/${n}`, text: readText(`/etc/ssl/${n}`, 4 * 1024 * 1024) }));
        if (etc.denied) backups.push({ file: '/etc/ssl (its list of files)', text: null });
        const certText = readText('/etc/ssl/cert.pem', 4 * 1024 * 1024);
        notes = appleNote(inc, { version: macos, certText });
        // 0.1.17: the file itself, when it holds a CA eMudhra revoked on 7 Nov 2026 or the root above them (REVIEW)
        const own = certPemReviewRow(inc, macos, certText);
        if (own) { results.push({ incident: inc.id, ...own }); print('REVIEW', short(own.file)); note('33', own.reason); }
        // REVIEW rows, never a status that moves the exit code: the files Apple says not to put back
        for (const row of backupRows(inc, macos, backups)) { results.push({ incident: inc.id, ...row }); print('REVIEW', short(row.file)); note('33', row.reason); }
      } catch (e) { notes = [`what Apple says of this Mac's release could not be worked out here (${String(e?.message ?? e).slice(0, 120)})`]; }
      for (const n of notes) note('2', n);
      appleSaid = { version: macos, appleFix: appleFixState(macos, inc.appleFix.releases), source: inc.appleFix.source, notes };
    }
    gaps(results, inc, 'search', deniedVenvs, { found: foundUnread, links, deep, levels: 5 });
    // found, but not tested (lib/discover.mjs says why): UNKNOWN, never dropped
    for (const u of untested) {
      results.push({ incident: inc.id, kind: 'curl', status: 'UNKNOWN', ...u.fields, reason: u.reason });
      print('UNKNOWN', u.label); note('33', u.reason);
    }
    notRunRow(results, inc, 'trust', notRun);
    // W4: pip's own list in the machine's Python folders, read by key: REVIEW rows (pip trusts it by default beside the
    // system's trust; whether such a line should be EXPOSED is the owner's open question, lib/probe.mjs pipListRows)
    {
      const pipDirs = [...new Set(SITE_PATTERNS.flatMap((p) => expand(p, [], [])).map((d) => realPath(d) ?? d))];
      // W3: the Pythons apps carry (Blender, Unity's Emscripten): their bundled certifi, and pip's list beside it
      const appDirs = [...new Set((inc.appPythons ?? []).flatMap((p) => expand(p, [], [])).map((d) => realPath(d) ?? d))].filter((d) => !pipDirs.includes(d));
      for (const row of pipListRows(inc, [...pipDirs, ...appDirs])) { results.push({ incident: inc.id, ...row }); print('REVIEW', `pip's own list  ${short(row.file)}`); note('33', row.reason); }
      for (const row of appCertifiRows(inc, appDirs)) { results.push({ incident: inc.id, ...row }); print('REVIEW', `an app's bundled certifi  ${short(row.file)}`); note('33', row.reason); }
    }
    // the test hosts' certificates expire: after that a container (which has no forced-roots control) would read every
    // refusal as SAFE, so containers are UNKNOWN once the incident's notAfter has passed
    const expired = canaryExpired(inc);
    if (expired) note('33', `the test hosts' certificates expired on ${inc.canaryNotAfter}: containers can't be tested against them`);
    hostVarsRow(results, inc, 'containers');
    // Running containers keep their image's trust list, whatever the host has.
    // W10: say what wasn't looked at, in words: a stopped engine, or containers left out on purpose
    if (flag('--no-containers')) note('2', 'containers were not checked (--no-containers)');
    for (const engine of flag('--no-containers') ? [] : ['docker', 'podman'].filter((e) => findOnPath(e))) {
      const list = listContainers(engine);
      if (list === null) { note('2', `${engine === 'docker' ? 'Docker' : 'Podman'} is not running, so it has no running containers to check (start it and run again to include them)`); continue; }
      if (list.error) { results.push({ incident: inc.id, kind: 'containers', engine, status: 'UNKNOWN', reason: list.error }); print('UNKNOWN', `${engine} containers`); note('33', list.error); continue; }
      for (const ct of list) {
        const r = expired ? { status: 'UNKNOWN', trusted: [], tested: 0, reason: `the test hosts' certificates expired on ${inc.canaryNotAfter}, so a refusal here would prove nothing` } : await checkContainer(engine, ct, canaries, { controlUrl: inc.advisory });
        const row = { incident: inc.id, kind: 'container', engine, container: ct.name, image: ct.image, ...r, fix: r.status === 'EXPOSED' ? inc.fixes.container : undefined };
        results.push(row);
        print(r.status, `${engine} ${ct.name}  ${ct.image}${r.tool ? `  (via ${r.tool})` : ''}`, r.status === 'EXPOSED' ? c('31', `  trusts ${r.trusted.length}/${r.tested}`) : '');
        if (r.status === 'UNKNOWN') note('33', r.reason);
        if (row.fix) note('2', `fix: ${row.fix}`);
      }
      if (!list.length) note('2', `${engine}: no running containers (images that aren't running aren't checked: rebuild them before you start them)`);
    }
    const down = canaries.filter((x) => !x.up).length;
    if (down) note('33', `${down} of ${canaries.length} test hosts did not answer`);
    if (searchable.length) note('2', `virtual environments were looked for in ${searchable.length} folder${searchable.length === 1 ? '' : 's'}, 5 levels deep; ${namesSaid([...TRUST_NOT_WALKED, LIBRARY, VENV_PACKAGES_SAID])}`);
  }
  // A trust check that found nothing to test is not an all-clear: possible anywhere, and always so for the machine itself
  // on Windows, whose program names discover() doesn't look for (a container row must not hide that). Up to 0.1.6
  // nothing was printed here, and the exit code could be 0.
  // Counted from the host's own runtime rows: a container row used to stand in for them (0.1.8: one container SAFE,
  // nothing tested on the machine, exit 0).
  if (inc.type === 'trust' && (platform() === 'win32' || !hostRowsOf(results))) {
    const reason = platform() !== 'win32' ? 'no runtime was found to test'
      : results.some((r) => r.kind === 'container') ? 'the runtimes on this machine were not checked: Windows is not supported yet' : 'not checked on Windows yet (Windows is not supported)';
    results.push({ incident: inc.id, kind: 'runtimes', status: 'UNKNOWN', reason });
    print('UNKNOWN', reason);
  }

  // every copy of each program on PATH (a fixed one first used to hide a vulnerable one behind it); a program that
  // isn't there gets its own receipt row naming PATH (go and cloudflared in the trust incident used to get none)
  // on Windows (not supported) program checks look in macOS and Linux places only: not checked, never "not found"
  if (inc.type === 'binaries') gaps(results, inc, 'binary', []);
  for (const rule of platform() === 'win32' ? [] : inc.binaries ?? []) {
    const listed = [];
    const rows = checkBinaryAll(rule, undefined, { listed });
    notRunRow(results, inc, rule.binary, rows.notRun ?? []);
    for (const r of rows) {
      const row = { incident: inc.id, kind: 'binary', binary: rule.binary, ...r, fix: r.status !== 'SAFE' ? rule.fix : undefined };
      results.push(row);
      print(r.status, `${rule.binary} ${r.version}  ${short(r.bin)}`);
      if (r.reason) note({ EXPOSED: '31', SAFE: '2' }[r.status] ?? '33', r.reason);
      if (r.status === 'EXPOSED') note('2', `fix: ${rule.fix}`);
    }
    // The reason names where this check looks, including a rule's extraDirs (PHP's sbin folders, where php-fpm lives).
    // The receipt names the folders it actually listed. Up to 0.1.10 the receipt was the extraDirs as written, so the
    // php all-clear's receipt carried thirteen folders that are not on this machine and five glob patterns
    // (/opt/homebrew/opt/php@*/bin) that are not paths at all — the AUDIT-10 defect in a second check, found by
    // building the rule that now refuses it. PATH itself is one setting, not a place, so it stays declared.
    const extra = rule.binaryNames ? rule.extraDirs ?? [] : [];
    if (!rows.length && !(inc.type === 'binaries' && missingRoots.length)) allClear(results, inc, 'binary', `${rule.binary} not found on PATH${extra.length ? ` or in ${extra.join(', ')}` : ''} (searched: ${short(process.env.PATH ?? '')})`, [saw(`PATH: ${process.env.PATH ?? ''}`), ...new Set(listed), ...(rule.tmpTrace ? tempDirs() : [])], undefined, { why: 'this check reads the programs on PATH and the temp directories, and --paths does not add to them' });
  }

  // A repository git could not read (a partial clone missing what git would have to fetch, an ownership refusal, a
  // timeout) is UNKNOWN with git's reason, and is left out of the count in the SAFE line: it was not looked at.
  const unread = (kind, repo, error) => {
    results.push({ incident: inc.id, kind, status: 'UNKNOWN', repo, reason: `git could not read this repository (${error})` });
    print('UNKNOWN', short(repo)); note('33', `git could not read it: ${error}`);
  };
  const repoCount = (n) => `${n} local repositor${n === 1 ? 'y' : 'ies'}`;

  // sshd's own files on this machine (lib/sshd.mjs): read only; sshd is never run and never connected to
  if (inc.type === 'sshd') {
    // a throw here is one UNKNOWN row, never a stopped run that loses every other incident's rows
    let r;
    try { r = checkSshole(inc); } catch (e) { r = { status: 'UNKNOWN', reason: `this check stopped on an error, so sshd was not checked: ${String(e?.message ?? e).slice(0, 160)}` }; }
    const row = { incident: inc.id, kind: 'sshd', ...r, fix: r.status === 'EXPOSED' || r.status === 'REVIEW' ? inc.fix : undefined };
    results.push(row);
    print(r.status, r.reason);
    if (r.status === 'EXPOSED' || r.status === 'REVIEW') note('2', `${r.status === 'EXPOSED' ? 'fix' : 'check'}: ${inc.fix}`);
    note('2', `not covered: ${inc.notCovered}`);
  }

  // 12 Dec 2026: CPython's ssl module asked how it behaves (lib/pyssl.mjs), offline: memory buffers, no connection
  if (inc.type === 'pyssl') {
    let rows;
    try { rows = await checkPySsl(inc); } catch (e) { rows = [{ status: 'UNKNOWN', what: 'Python', reason: `this check stopped on an error, so Python's ssl module was not checked: ${String(e?.message ?? e).slice(0, 160)}` }]; }
    for (const r of rows) {
      results.push({ incident: inc.id, kind: 'pyssl', ...r, fix: r.status === 'EXPOSED' ? inc.fix : undefined });
      print(r.status, r.what);
      note({ EXPOSED: '31', SAFE: '2' }[r.status] ?? '33', r.reason);
    }
    if (rows.some((r) => r.status === 'EXPOSED')) note('2', `fix: ${inc.fix}`);
    note('2', `not covered: ${inc.notCovered}`);
  }

  // the running kernel and the installed packages against Ubuntu's own fixes (lib/ubuntu.mjs): /etc/os-release,
  // /proc/version_signature and dpkg's database are read; no program is run
  if (inc.type === 'linux-kernel' || inc.type === 'ubuntu-packages') {
    let r;
    try { r = (inc.type === 'linux-kernel' ? checkLinuxKernel : checkUbuntuPackages)(inc); } catch (e) { r = { status: 'UNKNOWN', reason: `this check stopped on an error, so it was not checked: ${String(e?.message ?? e).slice(0, 160)}` }; }
    results.push({ incident: inc.id, kind: inc.type, ...r });
    print(r.status, r.reason);
    if (r.fix) note('2', `${r.status === 'EXPOSED' ? 'fix' : 'check'}: ${r.fix}`);
    note('2', `not covered: ${inc.notCovered}`);
  }

  // 0.1.18: this Mac's macOS against Apple's latest security releases (lib/macos.mjs macosUpdateRow), from the version in
  // SystemVersion.plist; nothing is run
  if (inc.type === 'macos') {
    const rel = platform() === 'darwin' ? readMacosRelease() : { version: '', build: '' };
    const r = macosUpdateRow(inc, rel.version, platform(), rel.build);
    results.push({ incident: inc.id, kind: 'macos', ...r });
    print(r.status, `macOS${r.version ? ` ${r.version}` : ''}${r.status === 'SAFE' && !r.version ? '' : `  ${r.file}`}`);
    note({ EXPOSED: '31', SAFE: '2' }[r.status] ?? '33', r.reason);
    if (r.fix) note('2', `${r.status === 'EXPOSED' ? 'fix' : 'check'}: ${r.fix}`);
    note('2', `not covered: ${inc.notCovered}`);
  }

  // an Apple flaw in macOS itself, named by its CVE (lib/macos.mjs appleCveRow): the version and build read from
  // SystemVersion.plist against the releases Apple's notes list its fix in; nothing is run
  if (inc.type === 'apple-cve') {
    const rel = platform() === 'darwin' ? readMacosRelease() : { version: '', build: '' };
    const r = appleCveRow(inc, rel, platform());
    results.push({ incident: inc.id, kind: 'macos', ...r });
    print(r.status, `${r.label}${r.version ? `  macOS ${r.version}` : ''}${platform() === 'darwin' ? `  ${r.file}` : ''}`);
    note({ EXPOSED: '31', SAFE: '2' }[r.status] ?? '33', r.reason);
    if (r.fix) note('2', `fix: ${r.fix}`);
    note('2', `not covered: ${inc.notCovered}`);
  }

  // Apple build parity (gated, --apple-parity): Apple's own build read for a message a specific upstream fix adds,
  // beside one every build carries. Nothing is run; off a Mac it says the build is not here. lib/appleparity.mjs.
  if (inc.type === 'apple-parity') {
    let rows;
    try { rows = checkAppleParity(inc); } catch (e) { rows = [{ what: inc.product, label: inc.label, version: '', file: inc.program, status: 'UNKNOWN', reason: `could not be read: ${e.message}` }]; }
    for (const r of rows) {
      results.push({ incident: inc.id, kind: 'apple-parity', ...r });
      print(r.status, `${r.label}${platform() === 'darwin' ? `  ${r.file}` : ''}`);
      if (r.reason) note({ EXPOSED: '31', SAFE: '2' }[r.status] ?? '33', r.reason);
    }
    note('2', `not covered: ${inc.notCovered}`);
  }

  // 0.1.18: Claude Code's installs and their versions, from files only (lib/claudecode.mjs); claude is never run
  if (inc.type === 'claudecode') {
    let r;
    try { r = checkClaudeCode(inc.claudeCode, { home: HOME, os: platform() }); } catch (e) { r = { rows: [{ status: 'UNKNOWN', what: 'Claude Code', version: '', reason: `this check stopped on an error, so Claude Code's installs were not all read: ${String(e?.message ?? e).slice(0, 160)}` }], searched: [] }; }
    for (const row of r.rows) {
      const fix = row.status === 'EXPOSED' ? inc.fix : row.status === 'REVIEW' ? inc.reviewFix : undefined;
      results.push({ incident: inc.id, kind: 'claude-code', ...row, fix });
      print(row.status, `Claude Code ${row.what}${row.version ? ` ${row.version}` : ''}${row.path ? `  ${short(row.path)}` : ''}`);
      note({ EXPOSED: '31', SAFE: '2' }[row.status] ?? '33', row.reason);
    }
    if (r.rows.some((x) => x.status === 'EXPOSED')) note('2', `fix: ${inc.fix}`);
    else if (r.rows.some((x) => x.status === 'REVIEW')) note('2', `check: ${inc.reviewFix}`);
    if (!r.rows.length) allClear(results, inc, 'claude-code', `${inc.safeText} (looked in ${r.searched.length} place${r.searched.length === 1 ? '' : 's'}: the native installer's link and versions folder, npm's global folders, Homebrew's cask folder and the editors' extension folders)`, r.searched.length ? r.searched : [saw(`looked for ${inc.claudeCode.link}`)], undefined, { why: 'this check reads the places Claude Code\'s installers put it, and --paths does not add to them' });
    note('2', `not covered: ${inc.notCovered}`);
  }

  // A vendor's indicators of compromise (lib/iocs.mjs), read from files only: nothing found is run, no ssh program is
  // started, no process list is read
  if (inc.type === 'iocs') {
    let r;
    try { r = checkIocs(inc.iocs, { home: HOME, tmpDirs: tempDirs() }); } catch (e) { r = { rows: [{ status: 'UNKNOWN', what: 'indicators', reason: `this check stopped on an error, so the indicators were not all looked for: ${String(e?.message ?? e).slice(0, 160)}` }], searched: [] }; }
    for (const row of r.rows) {
      const fix = row.status === 'EXPOSED' ? inc.iocs.fix : row.status === 'REVIEW' ? inc.iocs.reviewFix : undefined;
      results.push({ incident: inc.id, kind: 'ioc', ...row, fix });
      print(row.status, `${row.what}${row.path ? `  ${short(row.path)}` : ''}`);
      note({ EXPOSED: '31' }[row.status] ?? '33', row.reason);
    }
    if (r.rows.some((x) => x.status === 'EXPOSED')) note('2', `fix: ${inc.iocs.fix}`);
    else if (r.rows.some((x) => x.status === 'REVIEW')) note('2', `check: ${inc.iocs.reviewFix}`);
    if (!r.rows.length) allClear(results, inc, 'ioc', `${inc.safeText} (looked in ${r.searched.length} place${r.searched.length === 1 ? '' : 's'}: ${inc.iocs.places ?? "the editors' extension folders, cached extension packages, authorized_keys, the dropped files' paths and the temp folders"})`, r.searched, undefined, { why: 'this check reads the home folder\'s editor, ssh and LaunchAgent folders and the temp folders, and --paths does not add to them' });
    note('2', `not covered: ${inc.notCovered}`);
  }

  if (inc.type === 'installs') {
    // Read-only: versions from the product's own files, dropped files in site-packages by hash, local image digests.
    // Nothing found is run (lib/installs.mjs).
    const show = (r0, what, fix0) => {
      // a row of a product with its own fix and review advice (0.1.18: Brave, Vivaldi and Edge in Chrome's file) carries
      // them; every other row gets the incident's
      const { fix: ownFix, reviewFix: ownReview, ...r } = r0;
      const fix = ownFix ?? fix0;
      // reviewFix is advice about a file on this machine. A row about an image is not one: until 2 Nov 2026 a moved Docker
      // tag told a healthy machine to rotate every secret (seat 8).
      const review = r.engine ? undefined : ownReview ?? inc.reviewFix;
      results.push({ incident: inc.id, kind: 'install', ...r, fix: r.status === 'EXPOSED' ? fix : r.status === 'REVIEW' ? review : undefined });
      print(r.status, what);
      if (r.reason) note({ EXPOSED: '31', SAFE: '2' }[r.status] ?? '33', r.reason);
      if (r.status === 'EXPOSED') note('2', `fix: ${fix}`);
      else if (r.status === 'REVIEW' && review) note('2', `check: ${review}`);
    };
    // what was looked at, for the all-clear's receipt; folders that couldn't be opened, for UNKNOWN rows
    const searched = [], denied = [], foundUnread = [], links = [], deep = [], macKept = [];
    let lookedFor = '';
    if (inc.versionFiles) {
      const v = inc.versionFiles;
      const reached = [];
      for (const r of checkVersionFiles(v, { reached })) show(r, `${r.product ?? v.product}${r.label ? ` (${r.label})` : ''} ${r.version}  ${short(r.path)}`, v.fix);
      // The places the walk reached, never the incident file's sentence about them. `lookedIn` is prose — "GitLab's
      // version files under /opt/gitlab and /home/git/gitlab" — and up to 0.1.10 it WAS the whole receipt behind the
      // all-clear: on a machine with no GitLab it named two folders that are not there and nothing had been opened,
      // so a reader had nothing to check and the receipt rule could not tell (AUDIT-10). It is a description, which
      // belongs in the sentence a reader is given, so it moved to the reason below.
      searched.push(...new Set(reached));
      lookedFor = v.lookedIn;
    }
    if (inc.sitePackages) {
      // an explicit --paths that doesn't exist is a search of nothing: UNKNOWN, not an all-clear for that part
      if (explicitPaths && !searchable.length) show({ status: 'UNKNOWN', reason: `none of the folders given with --paths exist (${roots.map(short).join(', ')}), so no virtual environment there was searched` }, 'folders given with --paths');
      denied.push(...lockedRoots);
      const walked = [];
      const dirs = sitePackagesDirs({ roots: searchable, denied, found: foundUnread, links, walked, deep, kept: macKept });
      for (const r of checkSitePackages(inc.sitePackages, dirs)) show(r, `${r.what}  ${short(r.dir)}`, inc.sitePackages.fix);
      // the folders the person asked about as well as the environments found in them: a --paths folder with no virtual
      // environment in it left nothing in the receipt, so the all-clear could not be read as having searched the one
      // place the reader named (AUDIT-11)
      searched.push(...dirs, ...walked.filter((r) => !dirs.includes(r)));
    }
    // release/0.1.19-candidate (Starlette, the MCP Python SDK, FastMCP): the Python lockfiles and requirements files
    // under the folders searched, read as text (lib/lockfiles.mjs pyLockKind). What a project pins is what its next
    // install fetches; what is installed now is the site-packages part above. Nothing in a project is run.
    if (inc.pyLockfiles) {
      const lockDenied = [...lockedRoots], lockLinks = [], lockDeep = [];
      for (const f of lockfilesUnder(searchable, LOCK_DEPTH, lockDenied, lockLinks, { deep: lockDeep, kindOf: pyLockKind })) {
        const r = checkLockfile(f, inc.pyLockfiles);
        if (r.read) searched.push(f.path);
        for (const row of r.rows) show({ path: f.path, ...row }, `${row.what}  ${short(f.path)}`, row.fix ?? inc.pyLockfiles.fix);
      }
      // into this check's own gap lists, each folder once: the one gaps() call below reports them, and the --paths
      // folders that are not there, once
      for (const [to, from] of [[denied, lockDenied], [links, lockLinks], [deep, lockDeep]]) for (const d of from) if (!to.includes(d)) to.push(d);
    }
    if (inc.tmpTrace) {
      const temps = tempDirs();
      // a temp folder that can't be listed is a known place the marker would be: always UNKNOWN, and not in the receipt
      const tempsDenied = [];
      for (const t of tmpTraces(inc.tmpTrace, temps, tempsDenied)) show({ status: 'EXPOSED', path: t, reason: 'the malware ran on this machine: it leaves this marker each time it runs' }, short(t), inc.tmpFix ?? inc.sitePackages?.fix);
      foundUnread.push(...tempsDenied);
      // and one that isn't there was not searched either: it is no more a place this run opened than a denied one
      searched.push(...temps.filter((t) => !tempsDenied.includes(t) && pathState(t) === 'dir'));
    }
    // a check whose only source is a container engine's image list: with no engine read there is nothing to be SAFE about
    const imagesOnly = !!(inc.dockerDigests || inc.dockerVersions) && !inc.versionFiles && !inc.sitePackages && !inc.pyLockfiles && !inc.tmpTrace;
    if ((inc.dockerDigests || inc.dockerVersions) && flag('--no-containers')) {
      // left out on purpose, so never the exit code (as for a stopped engine), but never silence or SAFE either
      const reason = 'container images were not checked (--no-containers): run again without it to include them';
      if (imagesOnly) { results.push({ incident: inc.id, kind: 'install', engine: 'containers', status: 'REVIEW', notRunning: true, reason }); print('REVIEW', 'container images'); note('33', reason); }
      else note('2', reason);
    }
    if ((inc.dockerDigests || inc.dockerVersions) && !flag('--no-containers')) {
      hostVarsRow(results, inc, 'images');
      const byEngine = {};
      const engines = ['docker', 'podman'].filter((x) => findOnPath(x));
      // neither engine is on PATH: looked for and not there, which a reader can check by looking too
      // installed, but not on this PATH (cron, launchd and sudo often have a short one): there, and not asked
      const offPath = imagesOnly ? enginesOffPath(engines) : [];
      for (const { engine: e, path } of offPath) {
        const reason = `${e} is installed (${short(path)}) but not on this PATH, so its local images were not checked: add its folder to PATH and run again to include them`;
        results.push({ incident: inc.id, kind: 'install', engine: e, status: 'REVIEW', notRunning: true, reason });
        print('REVIEW', `${e} images`); note('33', reason);
      }
      if (!engines.length && !offPath.length && imagesOnly) { searched.push(saw('looked for docker on PATH'), saw('looked for podman on PATH')); lookedFor = 'docker and podman on PATH, and neither is installed there'; }
      for (const e of engines) {
        const list = localImageDigests(e);
        // installed but not running (Docker Desktop quit, a Podman machine stopped): its images weren't listed. A REVIEW
        // line, never the exit code (owner, 23 Oct 2026: a quit Docker Desktop is normal on a laptop)
        if (list === null) {
          const reason = `${e} is installed but not running, so its local images were not checked: start it and run again to include them`;
          results.push({ incident: inc.id, kind: 'install', engine: e, status: 'REVIEW', notRunning: true, reason });
          print('REVIEW', `${e} images`); note('33', reason); continue;
        }
        // permission denied, no answer, too much output: the images exist but weren't seen, which is not SAFE
        if (list.error) { show({ status: 'UNKNOWN', engine: e, reason: `${list.error}, so its local images were not checked` }, `${e} images`); continue; }
        // the engine's own list of its images: read from the engine, not from a place on disk, so it is declared
        byEngine[e] = list; searched.push(saw(`${list.length} ${e} image${list.length === 1 ? '' : 's'}`));
      }
      for (const r of checkImages(inc, byEngine)) show(r, `${r.engine} image ${r.what}`, inc.dockerFix);
    }
    gaps(results, inc, 'install', denied, { found: foundUnread, links, deep, levels: 5 });
    // nothing found in any part that could be looked at: the all-clear names every folder it searched. An engine that
    // couldn't be asked keeps its own UNKNOWN row (and the exit code at 2) beside it, and one that isn't running its
    // REVIEW row; a finding or another gap doesn't.
    const onlyEngineGaps = counted(results).every((r) => r.engine && (r.status === 'UNKNOWN' || r.notRunning));
    // (an image-only check has nothing but the engines: one of them unread, and the other's empty list is not an all-clear)
    if (onlyEngineGaps && !(imagesOnly && (!searched.length || counted(results).some((r) => r.engine)))) allClear(results, inc, 'install', `${inc.safeText ?? 'nothing found'} (looked${lookedFor ? ` for ${lookedFor},` : ''} in ${searched.length} place${searched.length === 1 ? '' : 's'}${inc.sitePackages ? '; pass --paths for a folder elsewhere' : ''})`, searched.filter(Boolean), inc.sitePackages ? [...VENV_NOT_WALKED, LIBRARY, VENV_PACKAGES_SAID, ...(macKept.length ? [keptSaid(macKept)] : [])] : undefined, inc.sitePackages ? undefined : { why: `this check reads ${inc.versionFiles?.product ?? 'the product'}'s own version files at the paths its installers use, and --paths does not add to them` });
    // the all-clear says this itself; with any other row the same line goes under them (seat 9)
    if (macKept.length && counted(results).length) {
      note('2', keptSaid(macKept));
      // and in --json, where a note isn't: on the first row of this check that has a status to read beside it
      const row = results.find((r) => r.incident === inc.id && r.status !== 'SAFE');
      if (row) row.notSearched = [...(row.notSearched ?? []), keptSaid(macKept)];
    }
    // what this check doesn't read, where the incident file says (0.1.16: Chrome's other channels and Chromium browsers)
    if (inc.notCovered) note('2', `not covered: ${inc.notCovered}`);
  }

  if (inc.type === 'bundled') {
    // Read-only: the decoder's own bytes in node and bun programs, in Python packages' native files and in Brotli
    // libraries, judged by the error text the fix added (lib/brotli.mjs). Nothing found is run.
    if (!json) out(c('2', 'Reads the Brotli decoder inside node, bun, Python packages and Brotli libraries; runs nothing.'));
    // every gap list the venv walk keeps is passed and reported, as for type installs: the links it declined, the folders
    // past its depth cap, macOS's kept folders. Before 0.1.16 only `denied` and `found` were, so on the branch's old base
    // those folders went unsaid beside a Brotli all-clear, and on today's base the walk refused to run without them.
    const denied = [...lockedRoots], foundUnread = [], links = [], walked = [], deep = [], macKept = [];
    if (explicitPaths && !searchable.length) {
      const reason = `none of the folders given with --paths exist (${roots.map(short).join(', ')}), so no virtual environment there was searched`;
      results.push({ incident: inc.id, kind: 'bundled', status: 'UNKNOWN', reason }); print('UNKNOWN', 'folders given with --paths'); note('33', reason);
    }
    const siteDirs = sitePackagesDirs({ roots: searchable, denied, found: foundUnread, links, walked, deep, kept: macKept });
    const places = { osRelease: '/etc/os-release', dpkgStatus: '/var/lib/dpkg/status', dpkgInfo: '/var/lib/dpkg/info', apkInstalled: '/lib/apk/db/installed', ldSoConf: '/etc/ld.so.conf', ldSoConfDir: '/etc/ld.so.conf.d', ldMuslPath: '/etc/ld-musl-*.path', ldSoPreload: '/etc/ld.so.preload' };
    const { rows, looked } = checkBundled(inc, { execPath: process.execPath, siteDirs, denied, places });
    // macOS's own copy (Apple's notes of 9 Nov 2026): one row from the version and Apple's words, read again from its
    // bytes in macOS's shared library cache since 14 Dec 2026 (lib/brotli.mjs appleCacheCopies), which settle it.
    // It is its own row and stands in for no other: the all-clear for copies on disk below still comes, naming where it looked.
    const apple = platform() === 'darwin' && inc.appleSystem ? appleSystemRow(inc, appleVersionLabel(readMacosRelease()), appleCacheCopies(inc.markers)) : null;
    if (apple) rows.unshift(apple);
    for (const r of rows) {
      results.push({ incident: inc.id, kind: 'bundled', ...r });
      const who = r.owner ? r.owner : r.label ? r.label : `${r.what}${r.version ? ` ${r.version}` : ''}`;
      print(r.status, `${who}  ${short(r.file)}`);
      if (r.reason) note({ EXPOSED: '31', SAFE: '2' }[r.status] ?? '33', r.reason);
      if (r.fix) note('2', `fix: ${r.fix}`);
    }
    gaps(results, inc, 'bundled', denied, { found: foundUnread, links, deep, levels: 5 });
    if (!counted(results).filter((r) => r.what !== 'macOS').length) allClear(results, inc, 'bundled', `${inc.safeText} (looked at node and bun on PATH and in ${(inc.nodeDirs ?? []).length + (inc.bunDirs ?? []).length} version-manager places, ${siteDirs.length} site-packages folder${siteDirs.length === 1 ? '' : 's'} and ${(inc.libPlaces ?? []).length} library places${searchable.length || !explicitPaths ? '; pass --paths for a folder elsewhere' : ''})`, looked, [...VENV_NOT_WALKED, LIBRARY, VENV_PACKAGES_SAID, ...(macKept.length ? [keptSaid(macKept)] : [])]);
    else if (macKept.length) note('2', keptSaid(macKept));
    note('2', `not covered: ${inc.notCovered}`);
  }

  // the window's start: an explicit UTC instant, or the review is UNKNOWN (up to 0.1.9 a bare date read SAFE: see
  // lib/workflows.mjs windowStart)
  const start = inc.type === 'workflows' ? windowStart(inc.since) : {};
  if (start.error) { results.push({ incident: inc.id, kind: 'workflow', status: 'UNKNOWN', reason: start.error }); print('UNKNOWN', 'workflow review'); note('33', start.error); }
  if (inc.type === 'workflows' && !start.error) {
    let repos = 0;
    const denied = [...lockedRoots], links = [], deep = [];
    for (const repo of reposUnder(searchable, 4, denied, links, { deep, bare: true })) {
      const added = workflowsAddedSince(repo, inc.since);
      // read, but the window isn't all here or a commit's time can't be read (a shallow repository, wherever it is cut;
      // a committer time that isn't a whole number): UNKNOWN with that reason, not as a repository git couldn't read
      if (added.own) { results.push({ incident: inc.id, kind: 'workflow', status: 'UNKNOWN', repo, reason: added.error }); print('UNKNOWN', short(repo)); note('33', added.error); continue; }
      if (added.error) { unread('workflow', repo, added.error); continue; }
      repos++;
      for (const w of added) {
        results.push({ incident: inc.id, kind: 'workflow', status: 'REVIEW', repo, ...w, fix: inc.fix });
        print('REVIEW', `${short(repo)}/${w.file}`, c('2', `  added ${w.commit}`));
      }
    }
    gaps(results, inc, 'workflow', denied, { links, deep, levels: 4 });
    // the all-clear names the instant and the date compared: up to 0.1.9 it said "since 2026-09-01", a day git read as
    // 1 Sep at the run's time of day
    if (counted(results).some((r) => r.status === 'REVIEW')) note('2', `check: ${inc.fix}`);
    else if (!counted(results).length) allClear(results, inc, 'workflow', `no workflow files added in commits dated on or after ${start.label} (committer date) in ${repoCount(repos)}`, searchable, [...REPO_NOT_WALKED, LIBRARY, NESTED_SAID]);
  }
  if (inc.type === 'secrets') {
    let repos = 0;
    const denied = [...lockedRoots], links = [], deep = [];
    for (const repo of reposUnder(searchable, 4, denied, links, { deep })) {
      const hits = scanRepo(repo);
      if (hits.own) { results.push({ incident: inc.id, kind: 'secret', status: 'UNKNOWN', repo, reason: hits.error }); print('UNKNOWN', short(repo)); note('33', hits.error); continue; }
      if (hits.error) { unread('secret', repo, hits.error); continue; }
      repos++;
      for (const h of hits) {
        if (h.unread) { results.push({ incident: inc.id, kind: 'secret', status: 'UNKNOWN', repo, file: h.file, reason: h.unread }); print('UNKNOWN', `${short(repo)}/${h.file}`); note('33', h.unread); continue; }
        results.push({ incident: inc.id, kind: 'secret', status: 'REVIEW', repo, file: h.file, line: h.line, type: h.type, masked: h.masked, fix: inc.fix });
        print('REVIEW', `${short(repo)}/${h.file}:${h.line}`, c('2', `  ${h.type} ${h.masked}`));
      }
    }
    gaps(results, inc, 'secret', denied, { links, deep, levels: 4 });
    if (counted(results).some((r) => r.status === 'REVIEW')) note('2', `check: ${inc.fix}`);
    else if (!counted(results).length) allClear(results, inc, 'secret', `no committed keys found in the files of ${repoCount(repos)} (current files; history needs gitleaks or trufflehog)`, searchable, [...REPO_NOT_WALKED, LIBRARY, NESTED_SAID]);
  }
  if (inc.type === 'wordpress') {
    const denied = [...lockedRoots];
    const privateDot = [], coreOnly = [], links = [], loose = [], deep = [];
    const sites = wordpressUnder(searchable, 5, denied, privateDot, coreOnly, links, { loose, deep, names: inc.rules.map((x) => x.plugin), mains: inc.rules.map((x) => x.mainFile) });
    for (const core of coreOnly) {
      const reason = 'WordPress core is here, but no plugins folder is where WordPress, a moved wp-content, Bedrock or its wp-config.php puts one, so its plugins were not checked: pass --paths for the folder that holds them';
      results.push({ incident: inc.id, kind: 'wordpress', site: core, status: 'UNKNOWN', what: 'plugins folder', reason });
      print('UNKNOWN', `${short(core)} · plugins folder`); note('33', reason);
    }
    const show = (where, f) => {
      results.push({ incident: inc.id, kind: 'wordpress', ...f, fix: f.fix ?? (f.status === 'REVIEW' ? inc.reviewFix : undefined) });
      print(f.status, `${short(where)} · ${f.what}`, f.reason ? c('2', `  ${f.reason}`) : '');
      if (f.status === 'EXPOSED') note('2', `fix: ${f.fix}`);
    };
    for (const site of sites) for (const f of checkSite(site, inc.rules, inc.addedSince)) show(site, f);
    // a plugins folder with no core found to use it (given with --paths, or a copy of a content folder), and a folder
    // given with --paths that is one listed plugin's own folder: checked, never passed over (WV-1), with or without its
    // main file (up to this fix only with it, so a backdoored copy missing rank-math-pro.php read SAFE: R2-N7)
    for (const p of loose) for (const f of checkPluginsFolder(p, inc.rules, inc.addedSince, searchable.filter((r) => dirname(r) === p).map((r) => basename(r)))) show(p, f);
    // A folder given with --paths that is a listed plugin's: its parent is checked for those plugins, once, however many of
    // them were named, or three paths at three copies counted nine rows (seat 8). A link counts by its own name or what
    // it points at (seat 7's D7b).
    const asked = new Map();
    const listedAt = (p) => inc.rules.filter((x) => basename(p) === x.plugin || isCopyName(basename(p), x.plugin) || pathState(join(p, x.mainFile)) === 'file');
    for (const r of searchable) {
      // the name given first, then what it points at, so a link named as the plugin isn't lost to its target's name (seat 9's W1)
      const p = [r, realPath(r) ?? r].find((x) => listedAt(x).length);
      if (!p || loose.includes(dirname(p))) continue;
      const a = asked.get(dirname(p)) ?? { r, rules: new Set(), names: [] };
      for (const x of listedAt(p)) a.rules.add(x);
      a.names.push(basename(p));
      asked.set(dirname(p), a);
    }
    for (const [parent, a] of asked) for (const f of checkPluginsFolder(parent, [...a.rules], undefined, a.names)) show(a.r, f);
    gaps(results, inc, 'wordpress', denied, { review: privateDot, links, deep, levels: 5 });
    // sites found with none of the listed plugins are named as found (up to b03e7be this said "no WordPress installs found")
    const looseSaid = loose.length ? `; ${loose.length} plugins folder${loose.length === 1 ? '' : 's'} with no WordPress core using ${loose.length === 1 ? 'it' : 'them'} checked, with none of the listed plugins` : '';
    if (!counted(results).length) allClear(results, inc, 'wordpress', `${sites.length ? `${sites.length} WordPress install${sites.length === 1 ? '' : 's'} found in ${searchable.length} folder${searchable.length === 1 ? '' : 's'} searched; none has any of the listed plugins` : `no WordPress installs found in ${searchable.length} folder${searchable.length === 1 ? '' : 's'} searched (run it on the server, or pass --paths)`}${looseSaid}`, [...searchable, ...loose], [...WP_NOT_WALKED, LIBRARY]);
    else if (counted(results).some((r) => r.status === 'REVIEW')) note('2', `check: ${inc.reviewFix}`);
  }
  if (inc.type === 'wordpress-core') {
    // WordPress core's version against the incident's fixes (lib/wordpress.mjs checkCore). The same walk as the plugin
    // incidents finds the installs; a core with no plugins folder is still a core here, so both lists are judged.
    const denied = [...lockedRoots];
    const privateDot = [], coreOnly = [], links = [], loose = [], deep = [];
    const cores = [...wordpressUnder(searchable, 5, denied, privateDot, coreOnly, links, { loose, deep }), ...coreOnly];
    for (const core of cores) for (const f of checkCore(core, inc.core)) {
      results.push({ incident: inc.id, kind: 'wordpress', ...f, fix: f.status === 'EXPOSED' ? inc.fix : undefined });
      print(f.status, `${short(core)} · ${f.what}`, f.reason ? c('2', `  ${f.reason}`) : '');
      if (f.status === 'EXPOSED') note('2', `fix: ${inc.fix}`);
    }
    gaps(results, inc, 'wordpress', denied, { review: privateDot, links, deep, levels: 5 });
    if (!counted(results).length) allClear(results, inc, 'wordpress', cores.length ? `${cores.length} WordPress install${cores.length === 1 ? '' : 's'} found in ${searchable.length} folder${searchable.length === 1 ? '' : 's'} searched; each is at or past WordPress's fix for its release line` : `no WordPress installs found in ${searchable.length} folder${searchable.length === 1 ? '' : 's'} searched (run it on the server, or pass --paths)`, searchable, [...WP_NOT_WALKED, LIBRARY]);
  }
  if (inc.type === 'lockfiles') {
    // Read-only: the lockfiles of the projects under the folders searched, as text (lib/lockfiles.mjs). Nothing in a
    // project is run or imported, node_modules is not opened, and no registry is asked.
    const denied = [...lockedRoots], links = [], deep = [];
    // npm's lockfiles, and (phase 3, malicious-packages) Python's when the incident has a PyPI rule: each walk once
    const walks = [[inc.lockfiles, undefined], ...(inc.pyLockfiles ? [[inc.pyLockfiles, pyLockKind]] : [])].filter(([rule]) => rule);
    const found = [];
    const read = [];
    for (const [rule, kindOf] of walks) {
      const these = lockfilesUnder(searchable, LOCK_DEPTH, denied, links, { deep, ...(kindOf ? { kindOf } : {}) });
      found.push(...these);
      for (const f of these) {
        const r = checkLockfile(f, rule);
        if (r.read) read.push(f.path);
        for (const row of r.rows) {
          results.push({ incident: inc.id, kind: 'lockfile', file: f.path, ...row });
          print(row.status, `${row.what}  ${short(f.path)}`);
          note({ EXPOSED: '31', SAFE: '2' }[row.status] ?? '33', row.reason);
          if (row.status === 'EXPOSED' || (row.status === 'REVIEW' && row.fix)) note('2', `fix: ${row.fix}`);
        }
      }
    }
    // a folder closed to both walks is listed once
    for (const l of [denied, links, deep]) l.splice(0, l.length, ...new Set(l));
    gaps(results, inc, 'lockfile', denied, { links, deep, levels: LOCK_DEPTH });
    const files = (n) => `${n} lockfile${n === 1 ? '' : 's'}`;
    // nothing pinned, nothing unread and no folder closed: the all-clear names the folders walked and every lockfile read
    if (!counted(results).length) allClear(results, inc, 'lockfile', `${inc.safeText} (${files(read.length)} read in ${searchable.length} folder${searchable.length === 1 ? '' : 's'} searched; pass --paths for a folder elsewhere)`, [...searchable, ...read], [...LOCK_NOT_WALKED, LIBRARY]);
    // beside any row, what the rows do not say: how many lockfiles were read in all (those with no row pin none of the packages)
    else if (found.length) note('2', `${files(read.length)} read in all; one with no line above pins none of the packages looked for`);
    note('2', `not covered: ${inc.notCovered}`);
  }
  if (inc.type === 'headers') {
    // your name and email are read from this machine to compare against; they are never printed or sent
    const h = scanHeaders({ home: HOME, roots: searchable });
    for (const u of h.unread) {
      results.push({ incident: inc.id, kind: 'header', status: 'UNKNOWN', file: u.file, reason: u.reason });
      print('UNKNOWN', short(u.file)); note('33', `could not read it: ${u.reason}`);
    }
    for (const f of h.findings) {
      results.push({ incident: inc.id, kind: 'header', status: f.status, file: f.file, where: f.where, carries: f.carries, to: f.to, fix: inc.fix });
      print(f.status, `${short(f.file)} · ${f.where}`, c('2', `  carries ${f.carries}, ${f.to}`));
    }
    gaps(results, inc, 'header', [...lockedRoots, ...h.denied], { links: h.links, deep: h.deep, levels: 4 });
    if (h.findings.length) note('2', `fix: ${inc.fix}`);
    // The receipt is the settings files that were read and the folders that were walked for a repository's own
    // settings — places a reader can open. Up to 0.1.10 it also carried the words "the environment", and on a machine
    // with no settings file that phrase was the whole receipt behind "no name or email in the 0 header settings found
    // in 0 files": nothing to go and check (AUDIT-10). The environment is still read, and the reason still says so.
    else if (!counted(results).length) allClear(results, inc, 'header', `no name or email in the ${h.settings} header setting${h.settings === 1 ? '' : 's'} found in ${h.read} file${h.read === 1 ? '' : 's'} and the environment`, [...h.files, ...searchable.filter((r) => !h.denied.includes(r))], searchable.length ? [...REPO_NOT_WALKED, LIBRARY, NESTED_SAID] : undefined);
    if (h.notUsed.length) note('2', `${h.notUsed.length} settings file${h.notUsed.length === 1 ? '' : 's'} this user can't open (so its tools can't read ${h.notUsed.length === 1 ? 'it' : 'them'} either): ${h.notUsed.slice(0, 4).map(short).join(', ')}${h.notUsed.length > 4 ? ', …' : ''}`);
    if (!h.id.name && !h.id.email) note('2', 'no git name or email is set, so only email-shaped values were looked for');
    note('2', `not covered: ${inc.notCovered}`);
  }
  finish(results);
  if (!json) console.log(c('2', `Source: ${inc.advisory}`));
}

// The receipt rule, enforced once more on the way out: a SAFE row that can't say what it looked at is not printed as one,
// however it was made (lib/report.mjs's safe() is the only intended way; this catches any other)
// (finish() has already checked each incident's rows, so this finds a row only if one was added outside an incident)
for (const r of withdrawUnreceipted(all)) { print('UNKNOWN', `the SAFE line for ${r.kind} above is withdrawn`); note('33', r.reason); }

// The notebook (--notebook; lib/notebook.mjs). It runs after every verdict is made and touches none of them: it can add
// a REVIEW row (which never changes the exit code) and nothing else. Anything that goes wrong in it is said in its own
// line and skipped: a crash here would exit 2 (lib/crash.mjs), and the notebook must never change a verdict.
function keepNotebook() {
  const book = { path: NOTEBOOK, history: 'none', written: false };
  if (!json) console.log(`\n${c('1', 'Notebook')} ${c('2', `(--notebook ${short(NOTEBOOK)})`)}`);
  if (NOTEBOOK_AS_ROOT) {
    book.reason = 'not read: run as root, Wardlatch keeps no notebook';
    book.why = 'run as root (under sudo, say), it would write as root into a folder another account may be able to change; run Wardlatch without sudo to keep a notebook';
  } else try {
    // what it records: the system CA bundles, each file once however many names it has, measured against each chosen
    // trust incident's withdrawn roots (Windows: none, as the trust check itself)
    const trust = chosen.filter((i) => i.type === 'trust' && Array.isArray(i.distrustedRoots) && i.distrustedRoots.length);
    const bundles = platform() === 'win32' ? [] : bundlesToMeasure(SYSTEM_BUNDLES);
    const live = trust.flatMap((inc) => bundles.map((p) => ({ incident: inc.id, roots: inc.distrustedRoots, m: measureBundle(p, inc.distrustedRoots) })));
    const read = readNotebook(NOTEBOOK);
    if (read.history) {
      book.history = 'used';
      const at = read.history.map((e) => e.last.at).sort().pop();
      if (at) book.from = at;
    } else book.reason = read.reason;
    for (const w of compareWithNotebook(read.history, live)) {
      const inc = trust.find((i) => i.id === w.incident);
      // names from the incident file, never from the notebook; numbers and the date the notebook was checked to hold
      const name = (f) => inc.distrustedRoots.find((r) => r.sha256 === f)?.name ?? f;
      const back = w.back.map(name);
      const was = w.then.checked.length === 2 ? 'neither withdrawn root' : w.then.checked.length === 1 ? 'not the withdrawn root' : `none of the ${w.then.checked.length} withdrawn roots`;
      const now = back.length === 1 ? `${back[0]} is back` : back.length === 2 && w.then.checked.length === 2 ? `both are back: ${back.join(' and ')}` : `${back.length} of them are back: ${back.join(', ')}`;
      const mac = platform() === 'darwin' && w.path === '/etc/ssl/cert.pem';
      // "then" is the notebook's record, and is said to be; "now" is this run's measurement
      const reason = `the notebook recorded that on ${w.then.at.slice(0, 10)} (UTC) this file held ${w.then.certificates} certificates and ${was}; this run measured ${w.now.certificates}, and ${now}. By that record, it was fixed then, and something has put ${back.length === 1 ? 'it' : 'them'} back since: apply the fix again${mac ? '. Apple says "A macOS software update can replace /etc/ssl/cert.pem with Apple\'s version" (support.apple.com/en-us/149555), so check again after each update' : ''}`;
      const fix = mac ? inc.fixes?.['curl:/usr/bin/curl:darwin'] : platform() === 'linux' ? inc.fixes?.['curl:linux'] : undefined;
      const row = { incident: inc.id, kind: 'notebook', status: NOTEBOOK_DECIDED.warningStatus, path: w.path,
        then: { at: w.then.at, certificates: w.then.certificates, sha256: w.then.sha256 },
        now: { certificates: w.now.certificates, sha256: w.now.sha256 }, back, reason, ...(fix ? { fix } : {}) };
      all.push(row);
      print(NOTEBOOK_DECIDED.warningStatus, `${w.path}: the notebook recorded it fixed, and it is not now`); note('33', reason);
      if (fix) note('2', `fix: ${fix}`);
    }
    // written only with something to record, and only over a file that is already a notebook (lib/notebook.mjs)
    // (a bundle read but not completely decoded WAS measured: it is not recorded, and the reason says so)
    // (and a bundle that was read but holds no certificate at all is its own case: every block in it WAS decoded, so
    // "not every block could be decoded" would be false, and it was read, so "nothing was measured" would be too)
    if (!live.some((x) => x.m.measured && x.m.complete)) book.why = !live.some((x) => x.m.measured)
      ? 'nothing it records was measured in this run (it records the system CA bundle, which the eMudhra trust check reads)'
      : live.every((x) => !x.m.measured || x.m.certificates === 0)
        ? 'the system CA bundle was read, but it holds no certificate at all, so this run cannot say a withdrawn root is absent from it, and records nothing'
        : 'the system CA bundle was measured, but not completely (not every block in it could be decoded as a certificate), so this run cannot say a withdrawn root is absent from it, and records nothing';
    else if (!read.replaceable) book.why = `left as it is, because ${read.reason}`;
    else {
      const w = writeNotebook(NOTEBOOK, serialize(nextEntries(read.history, live, new Date())));
      book.written = w.written;
      if (!w.written) book.why = w.reason;
    }
  } catch (e) {
    book.why = `skipped after an internal error (${String(e?.message ?? e).slice(0, 200)}): please report this`;
  }
  if (!json) {
    const had = book.history === 'used' ? `compared with what it recorded${book.from ? ` on ${book.from.slice(0, 10)} (UTC)` : ''}` : `no history: ${book.reason ?? 'none'}`;
    console.log(c('2', `Notebook: ${had}; ${book.written ? 'updated with this run' : `not updated: ${book.why}`}`));
  }
  return book;
}
const notebook = NOTEBOOK ? keepNotebook() : undefined;

const count = { SAFE: 0, EXPOSED: 0, UNKNOWN: 0, REVIEW: 0 };
for (const r of all) if (r.status in count) count[r.status]++;
const n = (s) => count[s];
// JSON.stringify escapes control characters below 0x20 and passes everything else through: DEL and C1, U+2028, bidi
// overrides, zero-width and tag characters. Two rules, so that --json is as safe to hand an agent as the text is (W1):
//   - a `reason`, at any depth, is prose a reader is given, and is escaped exactly as the text output is (\u{202e} in the
//     value itself);
//   - every other string keeps its real value (a path field must still name the real file), and every hidden character
//     in it is written as a JSON escape, so the JSON text holds none raw and JSON.parse gives the real value back.
// lib/escape.mjs says which characters count as hidden. Up to this fix only DEL and C1 were escaped, and only the second way.
const prose = (v) => (Array.isArray(v) ? v.map(prose) : v && typeof v === 'object'
  ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, k === 'reason' && typeof x === 'string' ? clean(x) : prose(x)])) : v);
// every EXPOSED row carries its incident's fix age (null when the fix date is unknown), as the text line says it
const aged = all.map((r) => { if (r.status !== 'EXPOSED') return r; const a = fixAge(chosen.find((i) => i.id === r.incident)?.fixPublished, TODAY); return { ...r, fixAgeDays: a.days, fixAge: a.text }; });
if (json) console.log(escapeJsonHidden(JSON.stringify(prose({ tool: 'wardlatch', version: VERSION, incidents: chosen.map((i) => ({ id: i.id, title: i.title, advisory: i.advisory, ...(i.kev ? { kev: kevRows(i) } : {}), ...(i.fixPublished ? { fixPublished: i.fixPublished } : {}) })), results: aged, ...(appleSaid ? { macos: appleSaid } : {}), ...(notebook ? { notebook } : {}) }), null, 1)));
else {
  console.log(`\n${count.SAFE} safe · ${n('EXPOSED')} exposed · ${n('UNKNOWN')} could not be tested${n('REVIEW') ? ` · ${n('REVIEW')} to review` : ''}`);
  const trust = chosen.find((i) => i.type === 'trust');
  if (trust) console.log(c('2', `Not covered here: ${trust.notCovered}`));
  console.log(c('2', 'Wardlatch, a free tool from Deimos AI LLC · https://wardlatch.tech/'));
}
process.exitCode = n('EXPOSED') ? 1 : n('UNKNOWN') ? 2 : 0;   // REVIEW lines inform; they don't fail a pipeline. exitCode, not exit(): long output must finish writing
