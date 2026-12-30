// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// rpg-stealer-2026-12: Jamf Threat Labs' report of 29 Dec 2026, checked by reading files only (lib/iocs.mjs). No part
// of the malware is here: every file is an empty or made-up stand-in at a path the report names.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, chmodSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkIocs } from '../lib/iocs.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'rpg-stealer-2026-12.json'), 'utf8'));
const R = INC.iocs;
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-rpg-'))); });
after(() => { rmSync(dir, { recursive: true, force: true }); });
let n = 0;
const fresh = () => { const d = join(dir, `h${n++}`); mkdirSync(join(d, 'Library', 'LaunchAgents'), { recursive: true }); mkdirSync(join(d, 'Library', 'Application Support'), { recursive: true }); return d; };
const put = (f, text = '') => { mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, text); return f; };
const plist = (label, args, extra = '') => `<?xml version="1.0"?>\n<plist version="1.0"><dict>${extra}<key>Label</key><string>${label}</string><key>ProgramArguments</key><array>${args.map((a) => `<string>${a}</string>`).join('')}</array></dict></plist>\n`;
const agent = (h, file, text) => put(join(h, 'Library', 'LaunchAgents', file), text);
const st = (h, rule = R) => checkIocs(rule, { home: h }).rows.map((r) => [r.status, r.what]);

test('R1 each path Jamf names is EXPOSED by itself, and a home without them has no row', () => {
  assert.deepEqual(st(fresh()), []);
  assert.equal(R.files.length, 7);
  for (const f of R.files) {
    const h = fresh(); const p = f.path.replace('~', h);
    if (/\.(plist|log)$/.test(p)) put(p, plist('x', ['/usr/bin/true'])); else mkdirSync(p, { recursive: true });
    const rows = checkIocs(R, { home: h }).rows;
    assert.deepEqual(rows.map((r) => [r.status, r.path]), [['EXPOSED', p]], f.path);
  }
});

test('R2 a renamed copy: an Apple name on a program outside Apple\'s folders is REVIEW, by label or by file name', () => {
  const h = fresh();
  agent(h, 'com.apple.weathersync.plist', plist('com.apple.weathersync', [`${h}/Library/Application Support/W/W.app/Contents/MacOS/W`]));
  assert.deepEqual(st(h), [['REVIEW', 'com.apple.weathersync.plist']]);
  const h2 = fresh(); agent(h2, 'helper.plist', plist('com.apple.helper', ['/Users/Shared/x']));
  assert.deepEqual(st(h2), [['REVIEW', 'helper.plist']]);
  const h3 = fresh(); agent(h3, 'com.apple.x.plist', plist('x', ['/opt/x']));
  assert.deepEqual(st(h3), [['REVIEW', 'com.apple.x.plist']]);
  // Program wins over ProgramArguments, so a system path in the arguments can't hide it
  const h4 = fresh(); agent(h4, 'com.apple.y.plist', plist('com.apple.y', ['/usr/bin/true'], '<key>Program</key><string>/tmp/y</string>'));
  assert.deepEqual(st(h4), [['REVIEW', 'com.apple.y.plist']]);
  // nor can a path that climbs out of a system folder, or a comment
  const h5 = fresh(); agent(h5, 'com.apple.z.plist', plist('com.apple.z', ['/usr/bin/../../tmp/z'], '<!-- <key>Program</key><string>/usr/bin/true</string> -->'));
  assert.deepEqual(st(h5), [['REVIEW', 'com.apple.z.plist']]);
  // comments that leave the marks of another behind, or never end, hide nothing that starts
  const h7 = fresh(); agent(h7, 'com.apple.w.plist', plist('com.apple.w', ['/tmp/w'], '<!<!-- a -->-- <key>Program</key><string>/tmp/v</string> <!-- b --><!-- <key>Program</key><string>/usr/bin/true</string> -->'));
  assert.match(checkIocs(R, { home: h7 }).rows[0].reason, /starts \/tmp\/v,/);
  const h8 = fresh(); agent(h8, 'com.apple.u.plist', '<plist><dict><!-- <key>Program</key><string>/usr/bin/true</string>');
  assert.deepEqual(st(h8), [['REVIEW', 'com.apple.u.plist']]);
  // the control: Apple's own program under an Apple name is quiet
  const h6 = fresh(); agent(h6, 'com.apple.ok.plist', plist('com.apple.ok', ['/usr/bin/true']));
  assert.deepEqual(st(h6), []);
});

test('R3 a renamed copy: one program in ~/Library handed the path of another is REVIEW; ordinary agents are quiet', () => {
  const h = fresh(); const L = `${h}/Library/Application Support`;
  agent(h, 'org.good.plist', plist('org.good', [`${L}/A &amp; B/Watch.app/Contents/MacOS/Watch`, `${L}/C/C.app/Contents/MacOS/C`]));
  const r = checkIocs(R, { home: h }).rows;
  assert.deepEqual(r.map((x) => [x.status, x.what]), [['REVIEW', 'org.good.plist']]);
  assert.match(r[0].reason, /A & B\/Watch/);
  // ~/library opens the same folder as ~/Library on a Mac's disk, and .APP the same as .app
  const c = fresh(); const C = `${c}/library/application support`;
  agent(c, 'org.case.plist', plist('org.case', [`${C}/W.APP/Contents/MacOS/W`, `${C}/C.APP`]));
  assert.deepEqual(st(c), [['REVIEW', 'org.case.plist']]);
  const q = fresh(); const Q = `${q}/Library/Application Support`;
  agent(q, 'com.google.GoogleUpdater.wake.plist', plist('com.google.GoogleUpdater.wake', [`${Q}/Google/GoogleUpdater.app/Contents/MacOS/GoogleUpdater`, '--wake-all']));
  agent(q, 'com.example.node.plist', plist('com.example.node', ['/usr/local/bin/node', `${q}/x.mjs`]));
  put(join(q, 'Library', 'LaunchAgents', 'notes.txt'), 'com.apple.');
  assert.deepEqual(st(q), []);
});

test('R4 the agent\'s two state files under any folder name are REVIEW; one alone, or the named folder, is not doubled', () => {
  const h = fresh(); const A = join(h, 'Library', 'Application Support');
  put(join(A, 'Quiet', '.agent.lock')); put(join(A, 'Half', '.agent.lock')); put(join(A, 'Quiet', '.instance.json'), '{}');
  assert.deepEqual(st(h), [['REVIEW', 'Quiet']]);
  const k = fresh(); const K = join(k, 'Library', 'Application Support', 'Chrome.Updater');
  put(join(K, '.agent.lock')); put(join(K, '.instance.json'), '{}');
  assert.deepEqual(st(k), [['EXPOSED', 'Chrome.Updater']]);
});

test('R5 what can\'t be read is UNKNOWN, never a quiet all-clear', { skip: process.getuid?.() === 0 }, () => {
  const h = fresh(); agent(h, 'bin.plist', 'bplist00\x01');
  assert.deepEqual(st(h), [['UNKNOWN', 'bin.plist']]);
  const h2 = fresh(); const d = join(h2, 'Library', 'LaunchAgents'); chmodSync(d, 0o000);
  try { const r = st(h2); assert.ok(r.length && r.every((x) => x[0] === 'UNKNOWN'), JSON.stringify(r)); } finally { chmodSync(d, 0o755); }
});

test('R6 the command: EXPOSED exits 1 with the fix, a clean home is SAFE and says what it doesn\'t prove', () => {
  const cli = (home) => { const { NODE_OPTIONS, ...rest } = process.env; return spawnSync(process.execPath, ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs'), BIN, '--incident', INC.id], { encoding: 'utf8', env: { ...rest, HOME: home, NO_COLOR: '1' } }); };
  const bad = fresh(); mkdirSync(join(bad, 'Library', 'Application Support', 'Chrome.Updater'));
  const b = cli(bad); assert.equal(b.status, 1, b.stdout + b.stderr);
  assert.match(b.stdout, /^EXPOSED +Chrome\.Updater/m); assert.match(b.stdout, /from another device you trust/);
  const g = cli(fresh()); assert.equal(g.status, 0, g.stdout + g.stderr);
  assert.match(g.stdout, /^SAFE/m); assert.match(g.stdout, /not proof that a Mac is clean/); assert.doesNotMatch(g.stdout, /editors' extension folders/);
  assert.doesNotMatch(JSON.stringify(INC), /exploited|in the wild/i);
});
