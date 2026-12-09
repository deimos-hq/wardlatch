// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// wordpress-core-2026-11 (coverage plan phase 2, 9 Dec 2026): WordPress core's version from wp-includes/version.php,
// judged CVE by CVE against the fix for its own release line. Each test plants a site and says what it must report.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { coreVersion, checkCore } from '../lib/wordpress.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const PRELOAD = ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs')];
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'wordpress-core-2026-11.json'), 'utf8'));
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-wpcore-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
const site = (name, versionPhp, { plugins = true } = {}) => {
  const d = join(dir, name);
  mkdirSync(join(d, 'wp-includes'), { recursive: true });
  if (plugins) mkdirSync(join(d, 'wp-content', 'plugins'), { recursive: true });
  writeFileSync(join(d, 'wp-includes', 'version.php'), `<?php\n/**\n * The WordPress version string.\n */\n${versionPhp}\n$wp_db_version = 60717;\n`);
  return d;
};
const cli = (args) => {
  const { NODE_OPTIONS, ...rest } = process.env;
  const r = spawnSync(process.execPath, [...PRELOAD, BIN, ...args], { encoding: 'utf8', env: { ...rest, WARDLATCH_TEST_OWN_DIR: dir }, maxBuffer: 64 * 1024 * 1024 });
  return { code: r.status, out: r.stdout, err: r.stderr };
};
const cvesOf = (rows) => [...new Set(rows.flatMap((r) => (r.reason ?? '').match(/CVE-\d{4}-\d+/g) ?? []))].sort();
const judge = (v) => checkCore('/s', INC.core, () => Buffer.from(`<?php\n$wp_version = '${v}';\n`));

test('WC1 each version is told exactly the flaws its own line has (from the four CVE records)', () => {
  const ALL = ['CVE-2026-119977', 'CVE-2026-60137', 'CVE-2026-63030', 'CVE-2026-87902'];
  assert.deepEqual(judge('7.1.4'), [], 'the latest fix on the 7.1 line');
  assert.deepEqual(cvesOf(judge('7.1.3')), ['CVE-2026-119977']);
  assert.deepEqual(cvesOf(judge('7.1.1')), ['CVE-2026-119977', 'CVE-2026-87902']);
  assert.deepEqual(cvesOf(judge('7.0.1')), ALL);
  assert.deepEqual(cvesOf(judge('6.9.4')), ALL, 'all four reach 6.9');
  assert.deepEqual(cvesOf(judge('6.9.5')), ['CVE-2026-119977', 'CVE-2026-87902'], 'the SQL pair fixed at 6.9.5');
  assert.deepEqual(cvesOf(judge('6.8.5')), ['CVE-2026-119977', 'CVE-2026-60137', 'CVE-2026-87902'], '63030 starts at 6.9');
  assert.deepEqual(cvesOf(judge('6.7.5')), ['CVE-2026-119977', 'CVE-2026-87902'], 'the SQL pair starts at 6.8');
  assert.deepEqual(judge('6.8.12'), [], 'a back-ported line at its fix');
  assert.deepEqual(judge('4.7.39'), [], 'the oldest line WordPress still patches, at its fix');
  const old = judge('4.6.1');
  assert.deepEqual(cvesOf(old), ['CVE-2026-87902'], '119977 starts at 4.7');
  assert.match(old[0].reason, /no fix on the 4\.6 line/);
  assert.equal(judge('7.1.3')[0].status, 'EXPOSED');
  assert.match(judge('7.1.3')[0].reason, /CVE-2026-119977 \(.+\): fixed in 7\.1\.4/);
});

test('WC2 a pre-release of the fix is older than the fix; a later line than any listed is past every fix', () => {
  assert.deepEqual(cvesOf(judge('7.1.4-RC1')), ['CVE-2026-119977']);
  assert.deepEqual(judge('7.2.0'), []);
  assert.deepEqual(judge('7.2-alpha-61234'), [], 'a later line, as WordPress names its nightlies');
});

test('WC3 the version is read as the one plain $wp_version line, or UNKNOWN: never a guess, never SAFE', () => {
  const read = (text) => coreVersion('/s', () => (text === null ? null : Buffer.from(text)));
  assert.deepEqual(read("<?php\n$wp_version = '7.1.4';\n"), { version: '7.1.4' });
  assert.deepEqual(read('<?php\n$wp_version = "6.7.5";\n'), { version: '6.7.5' }, 'double quotes');
  assert.deepEqual(read("<?php\n\t$wp_version   =   '6.8.1' ;\n"), { version: '6.8.1' }, 'spacing');
  assert.match(read("<?php\n$wp_version = '7.1.4';\n$wp_version = '5.0';\n").reason, /2 times/);
  assert.match(read("<?php\n$version = '7.1.4';\n").reason, /nowhere/);
  assert.match(read("<?php\n// $wp_version = '7.1.4';\n").reason, /nowhere/, 'a comment is not the setting');
  assert.match(read("<?php\n$wp_version = get_version();\n").reason, /nowhere/);
  assert.match(read(null).reason, /could not be read/);
  // read, but not a version a number can be compared with: UNKNOWN (mutation run, 9 Dec 2026: dropping this survived)
  const trunk = judge('trunk');
  assert.deepEqual(trunk.map((r) => r.status), ['UNKNOWN']);
  assert.equal(trunk[0].version, 'trunk');
  for (const t of ["<?php\n$wp_version = get_version();\n", null]) {
    const rows = checkCore('/s', INC.core, () => (t === null ? null : Buffer.from(t)));
    assert.deepEqual(rows.map((r) => r.status), ['UNKNOWN']);
  }
});

test('WC4 the command: every install found is judged, with or without a plugins folder; the all-clear only when all are fixed', () => {
  const a = site('wc4-a', "$wp_version = '7.0.1';"), b = site('wc4-b', "$wp_version = '7.1.4';"), c = site('wc4-c', "$wp_version = '6.9.4';", { plugins: false });
  const r = cli(['--incident', 'wordpress-core-2026-11', '--paths', a, '--paths', b, '--paths', c, '--no-containers', '--json']);
  const rows = JSON.parse(r.out).results.filter((x) => x.incident === 'wordpress-core-2026-11');
  const by = (s) => rows.filter((x) => x.site === s);
  assert.deepEqual(by(a).map((x) => x.status), ['EXPOSED'], r.out);
  assert.deepEqual(cvesOf(by(a)), ['CVE-2026-119977', 'CVE-2026-60137', 'CVE-2026-63030', 'CVE-2026-87902']);
  assert.deepEqual(by(b), [], 'a fixed site adds no row of its own');
  assert.deepEqual(by(c).map((x) => x.status), ['EXPOSED'], 'a core with no plugins folder is still a core');
  assert.ok(!rows.some((x) => x.status === 'SAFE'), 'no all-clear while a site is exposed');
  assert.ok(by(a)[0].fix.includes('7.1.4'), 'the fix names the latest release');

  const ok = cli(['--incident', 'wordpress-core-2026-11', '--paths', b, '--no-containers']);
  assert.match(ok.out, /SAFE .*1 WordPress install found .* each is at or past WordPress's fix for its release line/);
  const empty = join(dir, 'wc4-empty');
  mkdirSync(empty, { recursive: true });
  const none = cli(['--incident', 'wordpress-core-2026-11', '--paths', empty, '--no-containers']);
  assert.match(none.out, /no WordPress installs found/);
});

test('WC5 the incident carries CISA\'s four rows and a fixed version on every line each record names', () => {
  assert.deepEqual(INC.kev.map((k) => k.cve), ['CVE-2026-119977', 'CVE-2026-60137', 'CVE-2026-63030', 'CVE-2026-87902']);
  const r = (cve) => INC.core.find((x) => x.cve === cve);
  assert.equal(r('CVE-2026-119977').fixedIn.length, 25);
  assert.equal(r('CVE-2026-119977').affectedFrom, '4.7');
  assert.equal(r('CVE-2026-87902').affectedFrom, undefined, 'every older line is affected');
  assert.deepEqual(r('CVE-2026-60137').fixedIn, ['6.8.6', '6.9.5', '7.0.2']);
  assert.deepEqual(r('CVE-2026-63030').fixedIn, ['6.9.5', '7.0.2']);
});
