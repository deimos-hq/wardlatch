#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The daily coverage sweep's last step (.github/workflows/coverage-sweep.yml; docs/COVERAGE-PROTOCOL.md): one GitHub
// issue per unnamed item the coverage check found, opened or updated with `gh`, labelled coverage-gap.
//
//   node scripts/coverage/check.mjs --snapshot s.json --json > check.json
//   node scripts/coverage/gap-issues.mjs check.json [--repo owner/name]
//
// One issue per item (except the Ubuntu-only items, which share one issue: see ubuntuOnly), found again by its title's start, "Coverage gap: <key> (", in any state: an open one is updated,
// a closed one is reopened (the item is still neither named nor declined, so closing it did not settle it). It only
// opens, edits, labels and reopens issues: it never commits, pushes or opens a pull request. A human writes the
// incident or the decline. A check that was not a complete read files nothing and exits 1.
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { FIRST, classFirst } from './check.mjs';

export const LABEL = 'coverage-gap';
export { FIRST, classFirst };
/** "Coverage gap: <key> (<classes>)", the identity and equivalence classes named first. */
export const titleOf = (g) => `Coverage gap: ${g.key} (${[...g.classes].sort((a, b) => (FIRST.includes(b) - FIRST.includes(a)) || a.localeCompare(b)).join(', ')})`;
export const prefixOf = (key) => `Coverage gap: ${key} (`;

/** The issue text for one gap: what the source says, where, and what a maintainer does next. */
export function bodyOf(g, { read, since } = {}) {
  return [
    `The daily coverage sweep (snapshot read ${read ?? '?'}, window from ${since ?? '?'}) found an item in a class Wardlatch covers that no incident names and no decline covers.`,
    '',
    `- Item: ${g.key}`,
    `- Classes: ${g.classes.join(', ')}`,
    `- Source: ${g.source}${g.kev ? ` (CISA KEV, added ${g.kev.dateAdded})` : ''}`,
    `- Component: ${g.component}`,
    `- Impact: ${g.impact}`,
    ...(g.releases?.length ? [`- Fixed in: ${g.releases.join('; ')}`] : []),
    ...(g.cert ? [`- CERT/CC: ${g.cert}`] : []),
    '',
    'Next: write an incident that names it, or add a one-line decline with a review date to scripts/coverage/declined.json (docs/COVERAGE-PROTOCOL.md). This issue is reopened by the sweep while the item stays a gap.',
  ].join('\n');
}

/**
 * The actions for a check result against the issues that exist (`existing`: [{ number, title, state }]).
 * → [{ do: 'create' | 'edit' | 'reopen', number?, title, body }]: one per gap, class first.
 */
/** The key of the one issue that holds every Ubuntu-only gap (below). */
export const UBUNTU_KEY = 'osv-ubuntu';
/** A gap that only Ubuntu's records hold, and that CISA does not list: one of many a day, settled together by
 *  regenerating the linux-kernel and ubuntu-packages data, so they share one issue instead of one each. */
export const ubuntuOnly = (g) => g.source === 'osv-ubuntu' && !(g.classes ?? []).includes('exploited');

/** The one issue for the Ubuntu-only gaps: how many, which (the first 100), and the two commands that settle them. */
export function ubuntuBody(gs, { read, since } = {}) {
  return [
    `The daily coverage sweep (snapshot read ${read ?? '?'}, window from ${since ?? '?'}) found ${gs.length} item${gs.length === 1 ? '' : 's'} in Ubuntu's records (the kernel or a desktop package, Ubuntu priority high or critical) that the linux-kernel and ubuntu-packages incidents do not name yet. Ubuntu publishes such records most days, so they are held here in one issue rather than one each; anything CISA lists as exploited still gets its own issue.`,
    '',
    ...gs.slice(0, 100).map((g) => `- ${g.key}: ${g.component} (${g.impact})`),
    ...(gs.length > 100 ? [`- and ${gs.length - 100} more`] : []),
    '',
    'Next: regenerate the data and commit it: `node scripts/coverage/refresh.mjs --keep-ubuntu-zip /tmp/ubuntu.zip`, then `node scripts/coverage/ubuntu-data.mjs --zip /tmp/ubuntu.zip` (docs/COVERAGE-PROTOCOL.md). This issue is reopened by the sweep while any such item stays a gap.',
  ].join('\n');
}

/** OSV's malicious-package records (phase 3): dozens a day, settled by one regeneration, so they share one issue too. */
export const MALICIOUS_KEY = 'osv-malicious';
export const maliciousOnly = (g) => g.source === 'osv-malicious';
export function maliciousBody(gs, { read, since } = {}) {
  return [
    `The daily coverage sweep (snapshot read ${read ?? '?'}, window from ${since ?? '?'}) found ${gs.length} record${gs.length === 1 ? '' : 's'} in OSV's malicious-package data (npm and PyPI) that the malicious-packages incident does not name yet. OSV publishes such records every day, so they are held here in one issue rather than one each.`,
    '',
    ...gs.slice(0, 100).map((g) => `- ${g.key}: ${g.component}`),
    ...(gs.length > 100 ? [`- and ${gs.length - 100} more`] : []),
    '',
    'Next: regenerate the list and commit it: `node scripts/coverage/refresh.mjs`, then `node scripts/coverage/malicious-incident.mjs` (docs/COVERAGE-PROTOCOL.md). This issue is reopened by the sweep while any such record stays a gap.',
  ].join('\n');
}

export function plan(result, existing) {
  if (!result?.complete) throw new Error(`the coverage check was not a complete read (${(result?.why ?? ['no result']).join('; ')}): no issues filed`);
  const find = (key) => existing.find((i) => typeof i.title === 'string' && i.title.startsWith(prefixOf(key)));
  const act = (key, title, body) => {
    const has = find(key);
    if (!has) return { do: 'create', title, body };
    return { do: String(has.state).toUpperCase() === 'CLOSED' ? 'reopen' : 'edit', number: has.number, title, body };
  };
  const grouped = classFirst((result.gaps ?? []).filter(ubuntuOnly));
  const one = grouped.length ? [act(UBUNTU_KEY, `Coverage gap: ${UBUNTU_KEY} (${grouped.length} item${grouped.length === 1 ? '' : 's'}, linux)`, ubuntuBody(grouped, result))] : [];
  const mal = classFirst((result.gaps ?? []).filter(maliciousOnly));
  if (mal.length) one.push(act(MALICIOUS_KEY, `Coverage gap: ${MALICIOUS_KEY} (${mal.length} record${mal.length === 1 ? '' : 's'}, malicious)`, maliciousBody(mal, result)));
  return [...one, ...classFirst((result.gaps ?? []).filter((g) => !ubuntuOnly(g) && !maliciousOnly(g))).map((g) => {
    return act(g.key, titleOf(g), bodyOf(g, result));
  })];
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const a = process.argv.slice(2);
  const file = a[0], repo = a.includes('--repo') ? a[a.indexOf('--repo') + 1] : process.env.GITHUB_REPOSITORY;
  if (!file || !repo) { console.error('usage: node scripts/coverage/gap-issues.mjs <check.json> [--repo owner/name]'); process.exit(2); }
  const gh = (...args) => execFileSync('gh', [...args, '-R', repo], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
  const result = JSON.parse(readFileSync(file, 'utf8'));
  let actions;
  try {
    actions = plan(result, result.gaps?.length ? JSON.parse(gh('issue', 'list', '--label', LABEL, '--state', 'all', '--limit', '1000', '--json', 'number,title,state')) : []);
  } catch (e) { console.error(e.message); process.exit(1); }
  if (actions.length) gh('label', 'create', LABEL, '--color', 'B60205', '--description', 'An in-class fix no incident names and no decline covers', '--force');
  for (const x of actions) {
    if (x.do === 'create') gh('issue', 'create', '--title', x.title, '--body', x.body, '--label', LABEL);
    else {
      if (x.do === 'reopen') gh('issue', 'reopen', String(x.number));
      gh('issue', 'edit', String(x.number), '--title', x.title, '--body', x.body, '--add-label', LABEL);
    }
    console.log(`${x.do} ${x.number ?? ''} ${x.title}`.replace(/ {2}/, ' '));
  }
  console.log(`${actions.length} gap issue(s) filed or updated; ${result.ok ? 'the check passed' : 'the check failed'}`);
  process.exitCode = result.ok ? 0 : 1;
}
