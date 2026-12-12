// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// CPython's ssl module, asked how it behaves rather than which version it says it is (12 Dec 2026). Apple ships a
// Python 3.9 with fixes backported and the version left alone, so a version number proves nothing either way; the
// behaviour does. Two flaws, both "a missing input read as a pass":
//   CVE-2026-19553 (PSF-2026-44): SSLContext.wrap_bio() with check_hostname on and no server_hostname skips the
//     hostname check instead of raising ValueError.
//   CVE-2026-19552: ssl.get_server_certificate(addr, ca_certs=...) verifies the chain and never the identity: the
//     context it builds (_create_stdlib_context with CERT_REQUIRED) has check_hostname off.
// The probe is offline: memory BIOs, no socket, no handshake, so it runs with the stripped `version` environment
// (no proxy, CA or TMPDIR settings: it makes no connection for them to change). It runs with -I -S (no .pth file from site-packages runs:
// LiteLLM 1.107.0's cook.pth) from the copies lib/binaries.mjs copiesToRun() allows, plus /usr/bin/python3. A copy it
// does not run is a row of its own that says so, never silence. Each run carries a control: the same wrap_bio call WITH
// a hostname must succeed, or the copy is UNKNOWN (a probe that cannot succeed cannot tell fixed from vulnerable).
import { run } from './run.mjs';
import { copiesToRun } from './binaries.mjs';
import { pathState } from './files.mjs';
import { safe, saw } from './report.mjs';

export const PROBE = [
  'import ssl, sys, json',
  'o = {"version": sys.version.split()[0], "ssl": ssl.OPENSSL_VERSION}',
  'c = ssl.create_default_context()',
  'o["defaultChecks"] = bool(c.check_hostname)',
  'try:',
  '    c.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_side=False, server_hostname="example.com"); o["control"] = True',
  'except Exception as e:',
  '    o["control"] = False; o["controlError"] = repr(e)[:120]',
  'try:',
  '    c.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_side=False, server_hostname=None); o["noHostAccepted"] = True',
  'except ValueError:',
  '    o["noHostAccepted"] = False',
  'except Exception as e:',
  '    o["noHostAccepted"] = None; o["noHostError"] = repr(e)[:120]',
  'try:',
  '    s = ssl._create_stdlib_context(ssl.PROTOCOL_TLS_CLIENT, cert_reqs=ssl.CERT_REQUIRED)',
  '    o["getServerCertChecksHost"] = bool(s.check_hostname)',
  'except Exception as e:',
  '    o["getServerCertChecksHost"] = None; o["gscError"] = repr(e)[:120]',
  'print("WARDLATCH-PYSSL " + json.dumps(o))',
].join('\n');

/** The Pythons to ask: copiesToRun('python3') and /usr/bin/python3, deduplicated; plus the copies NOT run, with why. */
export function pythonsToAsk(pathEnv = process.env.PATH ?? '') {
  const c = copiesToRun('python3', pathEnv);
  const run = [...new Set([...c.run, ...(pathState('/usr/bin/python3') === 'file' ? ['/usr/bin/python3'] : [])])];
  return { run, notRun: c.notRun ?? [] };
}

/** One probe's output → a row. Exported for the tests, which feed it outputs no installed Python gives. */
export function verdict(bin, out, inc) {
  const line = String(out ?? '').split('\n').find((l) => l.startsWith('WARDLATCH-PYSSL '));
  let o; try { o = line && JSON.parse(line.slice(16)); } catch { o = null; }
  if (!o) return { status: 'UNKNOWN', what: bin, reason: `${bin} did not answer the probe, so its ssl module was not checked` };
  const what = `${bin} (Python ${o.version}, ${o.ssl})`;
  if (o.control !== true) return { status: 'UNKNOWN', what, version: o.version, reason: `the control failed (wrap_bio with a hostname: ${o.controlError ?? 'no answer'}), so this copy can't show the difference between fixed and vulnerable` };
  if (o.noHostAccepted === null || o.getServerCertChecksHost === null) return { status: 'UNKNOWN', what, version: o.version, reason: `the probe could not finish (${o.noHostError ?? o.gscError})` };
  const hits = [];
  if (o.noHostAccepted === true) hits.push('CVE-2026-19553: wrap_bio with hostname checking on and no hostname goes ahead and checks no hostname');
  if (o.getServerCertChecksHost === false) hits.push('CVE-2026-19552: get_server_certificate(ca_certs=...) checks the chain but never that it belongs to the host');
  if (!hits.length) return safe([bin], { what, version: o.version, reason: `asked directly: refuses wrap_bio with no hostname, and get_server_certificate checks the host` });
  return { status: 'EXPOSED', what, version: o.version, cves: hits.map((h) => h.slice(0, 14)), reason: `asked directly (not by version): ${hits.join('; ')}`, fix: inc.fix };
}

export async function checkPySsl(inc, { pathEnv, timeoutMs = 8000, ask = pythonsToAsk } = {}) {
  if (process.platform === 'win32') return [{ status: 'UNKNOWN', what: 'Python', reason: 'Windows is not checked' }];
  const { run: bins, notRun } = ask(pathEnv);
  const rows = [];
  for (const bin of bins) {
    const { err, stdout } = await run(bin, ['-I', '-S', '-c', PROBE], { purpose: 'version', timeout: timeoutMs });
    rows.push(err && !String(stdout ?? '').includes('WARDLATCH-PYSSL ') ? { status: 'UNKNOWN', what: bin, reason: `${bin} could not be run (${String(err?.code ?? err?.message ?? err).slice(0, 80)}), so its ssl module was not checked` } : verdict(bin, stdout, inc));
  }
  for (const n of notRun) {
    const bin = typeof n === 'string' ? n : n.bin ?? n.path ?? JSON.stringify(n);
    rows.push({ status: 'UNKNOWN', what: bin, reason: `not run: ${typeof n === 'object' && n.reason ? n.reason : 'Wardlatch runs only the copies it can trust (the first on PATH, compiled programs, the system one)'}; check it yourself with ${bin} -I -c "import ssl; ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname=None)" (fixed: ValueError)` });
  }
  if (!rows.length) rows.push(safe([saw('no python3 on PATH'), saw('no /usr/bin/python3')], { what: 'Python', reason: 'no python3 found on PATH or at /usr/bin/python3' }));
  return rows;
}
