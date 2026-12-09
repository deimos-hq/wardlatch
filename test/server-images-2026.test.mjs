// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// dockerVersions (coverage plan phase 2, 9 Dec 2026): TeamCity and Kestra run as images whose tags are releases.
// A local image of a listed repository is judged by its tag's release; a tag naming none is REVIEW, never SAFE.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkImages } from '../lib/installs.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const inc = (id) => JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', `${id}.json`), 'utf8'));
const D = '@sha256:' + 'a'.repeat(64);
const judge = (id, ...names) => checkImages(inc(id), { docker: names.map((n) => n + D) }).map((r) => [r.what.replace(D, ''), r.status]);

test('SI1 TeamCity: below 2026.1.3 / 2025.11.7 EXPOSED, older lines with no fix EXPOSED, fixed releases silent', () => {
  assert.deepEqual(judge('teamcity-2026-08',
    'jetbrains/teamcity-server:2026.1.2', 'jetbrains/teamcity-server:2026.1', 'docker.io/jetbrains/teamcity-server:2025.11.6-linux',
    'jetbrains/teamcity-server:2025.07.3', 'jetbrains/teamcity-server:2026.1.3', 'jetbrains/teamcity-server:2025.11.7', 'jetbrains/teamcity-server:2026.2.0'), [
    ['jetbrains/teamcity-server:2026.1.2', 'EXPOSED'], ['jetbrains/teamcity-server:2026.1', 'EXPOSED'],
    ['docker.io/jetbrains/teamcity-server:2025.11.6-linux', 'EXPOSED'], ['jetbrains/teamcity-server:2025.07.3', 'EXPOSED'],
  ]);
  const [row] = checkImages(inc('teamcity-2026-08'), { docker: ['jetbrains/teamcity-server:2025.07.3' + D] });
  assert.match(row.reason, /no fix for the 2025\.7 line/);
});

test('SI2 Kestra: the 1.0 line before 1.0.45 and 1.1 to before 1.3.21 EXPOSED; a v-prefixed tag is read', () => {
  assert.deepEqual(judge('kestra-2026-09',
    'kestra/kestra:v1.0.44', 'kestra/kestra:v1.2.9', 'kestra/kestra:1.3.20-full', 'kestra/kestra:v0.24.1',
    'kestra/kestra:v1.0.45', 'kestra/kestra:v1.3.21', 'kestra/kestra:v1.4.0'), [
    ['kestra/kestra:v1.0.44', 'EXPOSED'], ['kestra/kestra:v1.2.9', 'EXPOSED'], ['kestra/kestra:1.3.20-full', 'EXPOSED'], ['kestra/kestra:v0.24.1', 'EXPOSED'],
  ]);
});

test('SI3 a tag that names no release is REVIEW (never SAFE); other repositories are not this check\'s', () => {
  assert.deepEqual(judge('kestra-2026-09', 'kestra/kestra:latest', 'kestra/kestra:develop', 'kestra/kestra', 'Kestra/Kestra:LATEST'),
    [['kestra/kestra:latest', 'REVIEW'], ['kestra/kestra:develop', 'REVIEW'], ['kestra/kestra', 'REVIEW'], ['Kestra/Kestra:LATEST', 'REVIEW']]);
  assert.deepEqual(judge('kestra-2026-09', 'someone/kestra:v1.0.1', 'kestra/kestra-plugins:v1.0.1', 'localhost:5000/kestra/kestra:v1.0.1'), []);
  const [r] = checkImages(inc('teamcity-2026-08'), { docker: ['jetbrains/teamcity-server:latest' + D] });
  assert.match(r.reason, /does not say which release.*CVE-2026-63077: fixed in 2026\.1\.3 and 2025\.11\.7/);
});
