<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/deimos-hq/wardlatch/main/.github/assets/banner-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/deimos-hq/wardlatch/main/.github/assets/banner-light.png">
  <img alt="Wardlatch, a free leak check from Deimos AI LLC. Run npx wardlatch@latest: it runs on your machine, sends no telemetry and changes nothing. The drawing shows a key sliding into a warded lock and stopping against the first ward." src="https://raw.githubusercontent.com/deimos-hq/wardlatch/main/.github/assets/banner-light.png" width="1600">
</picture>

# Wardlatch

[![CI](https://github.com/deimos-hq/wardlatch/actions/workflows/ci.yml/badge.svg)](https://github.com/deimos-hq/wardlatch/actions/workflows/ci.yml)
[![CodeQL](https://github.com/deimos-hq/wardlatch/actions/workflows/codeql.yml/badge.svg)](https://github.com/deimos-hq/wardlatch/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15757/badge)](https://www.bestpractices.dev/projects/15757)
[![OpenSSF Scorecard](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.scorecard.dev%2Fprojects%2Fgithub.com%2Fdeimos-hq%2Fwardlatch%3Fbadge%3D1&query=%24.score&label=openssf%20scorecard&color=97ca00)](https://scorecard.dev/viewer/?uri=github.com/deimos-hq/wardlatch)
[![npm](https://img.shields.io/npm/v/wardlatch)](https://www.npmjs.com/package/wardlatch)

**A free security check of your own Mac or Linux machine against named incidents. Runs locally, sends no telemetry,
changes nothing.** A separate command, `wardlatch fix`, updates an npm lockfile the check reads EXPOSED, and runs
nothing you have not typed back ([docs/FIX.md](docs/FIX.md)). Two more, `wardlatch snapshot` and `wardlatch diff`,
fingerprint the tracked programs before and after an OS update and show which of them changed
([docs/DIFF.md](docs/DIFF.md)).

```
cd ~ && npx wardlatch@latest
```

What it checks (one line per check; every incident, with its source, is under [Incidents](#incidents)):

<!-- The checks list. Add a line when a check ships; keep it in the order of the Incidents section. -->
- **Certificate trust:** whether `node`, `curl`, `python3`, the system trust store, Python environments, pip and running
  containers still trust revoked or leaked certificate-authority keys, tested with real TLS connections and a control.
- **Vulnerable versions:** installed programs and pinned lockfile versions older than the fix for a named CVE (GPUStack,
  git, Claude Code, Visual Studio Code, React Server Components, FortiClient, Chrome, Brave, Vivaldi and Edge, PHP,
  GitLab, Plex and more), read from files, with CISA's dates printed when the CVE is in its Known Exploited
  Vulnerabilities catalog.
- **macOS itself:** whether this Mac is on Apple's latest security release for its line, whether it lacks a fix for an
  exploited flaw, and whether Apple still updates that line at all.
- **Swapped or poisoned files:** release binaries, Python packages and WordPress plugins matched by SHA-256, file name,
  version or install record, never run.
- **Backdoor indicators:** a vendor's published indicators for a tampered editor extension (the Claude Code extension
  builds one marketplace served on 29 Oct 2026): the attacker's key in `authorized_keys`, the dropped LaunchAgent and
  scripts, and the bundles by hash, read from files.
- **Your repositories:** workflow files added during a known campaign, and keys committed to code.
- **Your settings:** your name or email in the headers your tools send.
- **`--reach`:** which guarded data and credential files a program started from this terminal could open.

For CI and scripts: `npx wardlatch@latest --json`. Exit code 0 means nothing exposed and nothing failed (read any `REVIEW` lines), 1 something is exposed, 2 something
could not be tested; REVIEW lines don't change it. [docs/CI.md](docs/CI.md) has a GitHub Actions workflow.

**Does the wrong key still turn?** When a certificate authority's keys leak or are revoked, browsers update within
hours. The rest of your machine doesn't. curl, Node, Python and every project's own certificate bundle each keep their
own list of who to trust, and each has to be fixed on its own. Wardlatch asks each one.

Run it from your home folder (`cd ~` first), not from inside a project: npx also starts Wardlatch with the current
project's own `node_modules/.bin/node` if it has one, and applies its `.npmrc`; Wardlatch can't undo either. Use `@latest`: a bare `npx wardlatch` runs any copy already installed globally or in the current project, whatever its version (and npm older than 9.6.5 also reuses a copy npx cached earlier). If you installed Wardlatch, update that copy too (`npm install -g wardlatch@latest` for a global copy, `npm install wardlatch@latest` in the project), or remove it. `wardlatch --help` prints the version without running any check.

Runs on macOS and Linux, tested on both in CI. **Windows is not supported yet:** some checks don't look in Windows
locations, so a Windows run can miss what it should find. The trust check and the program checks say UNKNOWN there.

```
SAFE     node 26.12.0  /opt/homebrew/bin/node
EXPOSED  node 26.12.0  /usr/local/bin/node  trusts 6/12
         fix: update Node.js to 26.12.1, 24.22.1 or 22.23.4 or later ...
SAFE     curl 8.7.1  /usr/bin/curl
SAFE     certifi 2026.10.19  ~/Development/app/.venv

11 safe · 1 exposed · 0 could not be tested
```

## How it works

The certificate check doesn't compare version numbers (other checks read versions, file hashes or strings, and each
result says which). It asks each runtime to open a real, verified TLS connection to public test hosts
whose certificates are signed with the compromised keys, the way your own code would, with your own trust settings
(CA files, proxies; a setting that would load code into the test, such as `NODE_OPTIONS --require`, is not passed, and
the run says so in an UNKNOWN line).
If a runtime connects, it still trusts them. Two exceptions keep it from running what it checks: Python is started
with `-I -S`, so a `.pth` file or `sitecustomize.py` that changes its trust (pip-system-certs, for example) is not
applied, and, as before, the `certifi` in the own site-packages of a Python on your `PATH` is not tested yet (a
virtual environment's is); and every program runs from `/`, so a version manager picks your default, not the current project's.

Two checks keep the answer honest:

- **Is the test host up?** Each host is first reached with verification off. If none answers, the result is
  *could not be tested*, never *safe*.
- **Could this check have failed?** Each runtime is first run once per compromised root, with only that root forced in,
  against a test host chained to it. If it can't connect even then, the probe can't see exposure on that runtime, and
  the result is *could not be tested*, never *safe*. So is a root none of whose test hosts answered.

## What it looks at

- the first `node`, `curl` and `python3` on your `PATH`, the ones your shell runs, and any later copy that is a compiled
  program (a later copy that is a script is named, not run; `node_modules/.bin` folders and relative entries are
  dropped first, so a project can't have Wardlatch run its programs), plus the operating system's own trust: macOS's
  networking stack (Safari and Apple's apps) and, on Linux, the distribution's CA bundle (tested with curl; with no curl, python3 tests it, and with neither it is UNKNOWN)
- the bundle `REQUESTS_CA_BUNDLE` names, which requests and pip use in place of certifi (tested with curl)
- pip's own CA list (`pip/_vendor/certifi/cacert.pem`: older pips, or on Python 3.9 or older, use it alone for every
  download; pip 24.2 and later on Python 3.10 or later trust it by default, together with the system's trust) in the machine's
  Python folders, and the certifi inside apps' own Pythons (Blender, Unity's Emscripten Python), read as files, by key:
  a REVIEW line for each that still holds a withdrawn root
- on a Mac with Apple's update (macOS 27.2.1, 26.7.3, 15.8.3 or later), every copy of `cert.pem` left in `/etc/ssl`:
  a REVIEW line for each that still holds a withdrawn root, because Apple says not to restore one
- Python virtual environments (and their `certifi`) under `~/Development`, `~/code`, `~/src`, `~/projects`, `~/Projects`,
  `~/dev`, `~/work`, `~/Sites`, `/var/www`, `/srv/www` and `/Library/WebServer/Documents`, or the folders you give with `--paths`.
  A bundle is tested with curl only where that curl keeps to the CA file it is given; Apple's doesn't (it falls back to
  the system's trust, curl issue #12604, 2023), so on a Mac the bundle is read as a file and judged by key
- every running Docker or Podman container, checked from inside with the image's own curl, python3 or wget. Two
  controls come first: a normal site must open, and a self-signed one must be refused, or the result is "couldn't
  test". `--no-containers` skips them. Nothing is written into a container.

Whether a compiled program follows this fix turns on where its trust list lives, not on which language built it.
Some carry a copy of their own, and for those the system fix changes nothing — only a rebuild or an app update does.
An Electron app is one: its bundled Chromium and Node each carry a list, and both withdrawn roots are compiled into
the Electron frameworks we measured, so removing them from `/etc/ssl/cert.pem` leaves those apps trusting them. So is
Rust built against `webpki-roots`, which describes itself as "a compiled-in copy of the root certificates trusted by
Mozilla". Others read the system store at run time and do follow the fix: Rust through `rustls-native-certs` or
`native-tls`, and Go. Go is worth saying plainly, because it is both — a Go program reads the OS store as it runs (on
macOS through Apple's verifier), so it picks the removal up, and yet it still has to be rebuilt, because what a fixed
Go compiles in is the *refusal* of these intermediates and not a list of roots. Wardlatch prints what to rebuild or
update in each case. Check your browser on the advisory's own page.

## The Mac fix

**Apple shipped its fix on 9 November 2026: update to macOS 27.2.1, 26.7.3 or 15.8.3.** Apple says these releases remove
the two roots from `/etc/ssl/cert.pem`, along with three other eMudhra roots, and that on them the built-in command-line
tools stop accepting the 12 compromised certificates ([Apple](https://support.apple.com/en-us/149555)). The Mac fix is
for a Mac that can't update.

On a Mac, Wardlatch reads the macOS version from
`/System/Library/CoreServices/SystemVersion.plist` (a file read) and chooses the built-in curl's fix text by it;
on a release Apple names it also decides whether the file the built-in tools read stands in for a control Apple's
block makes fail, whether leftover backups are listed, and the one row for macOS's own Brotli; otherwise the results are
what the tools themselves do with the test hosts. It also says, as a note,
whether the file still holds the three other roots Apple's update removes. For two of them, `emSign Root CA - C1` and
`emSign ECC Root CA - C3`, Apple did not say their keys were compromised, so they change no result. The third,
`emSign Root CA - G1`, is the root above six RSA TLS CAs that eMudhra revoked on 7 Nov 2026 (reason
cessationOfOperation; it says it cannot demonstrate that their keys stayed inside the HSM,
[Mozilla bug 2083449, comment 82](https://bugzilla.mozilla.org/show_bug.cgi?id=2083449#c82)). From 0.1.17 a
`cert.pem`, or a copy of it in `/etc/ssl`, that holds G1 or one of those eight CAs is a REVIEW line, on any macOS
release, never EXPOSED and never a change to the exit code: the built-in tools read that file, and Apple says they don't
check whether a certificate has been revoked. The Mac fix doesn't remove G1; Apple's update does. We measured one Mac (10 Nov 2026) whose update from 27.2 to 27.2.1 replaced a `cert.pem` already
changed by hand with Apple's new file; other Macs and the 26.7.3 and 15.8.3 updates weren't measured. Apple says not to
restore a backup made before the update, and on a release Apple names Wardlatch says so of any backup in `/etc/ssl` that
still holds a withdrawn root (it reads them, never changes them).

`fix/fix-macos.sh` removes the two roots tied to the compromised eMudhra keys from `/etc/ssl/cert.pem` (the advisory's
change), and any other certificate carrying either root's key in whatever encoding (a copy with a bit changed, a root
re-issued with the same key, an EC point stored compressed, a key relabelled). It also removes any certificate
carrying one of seven **other** keys of this incident: the six compromised TLS intermediate keys (12 certificates,
because each intermediate was issued twice, under `emSign Root TLS CA - G3` and under `AAA Certificate Services`) and
`emSign Root TLS CA - G3`'s own key, which exists both cross-signed and self-signed. Removing the two roots is enough
only for a reader that insists on a chain ending at a self-signed root in the file; `/usr/bin/curl`, Apple's `git` and
the built-in `perl` take *every* CA certificate in the file as a trust anchor, so one of those intermediates left in
the bundle keeps trusting everything it issued. There are checks around all of it: a file it can't
fully check is refused unchanged — a certificate it can't read, a block that isn't a plain certificate, a `-----BEGIN`
marker anywhere but at the start of a line, a NUL byte anywhere in the file, or fewer fingerprints read than
certificates counted — no change on a fixed Mac, a dated backup it never overwrites, a check of the new file
before it replaces the old one, a check that what landed in the file is what it built — the one thing that makes it
put the original back — and a re-test it only reads when an ordinary website loads as a control, which reports and
never reverts. The re-test names the library it measures with (`CURL_SSL_BACKEND=openssl`), because the built-in
`curl` is built with both LibreSSL and Apple's Security framework and the variable picks one at run time: under
Apple's, the answer is about Apple's own block of these certificates rather than about this file. A *refusal* from
the test site is only read as one when the same probe, through the file as it was, accepted that site — a file
holding a withdrawn root had to be accepted, so a refusal of it means the probe can no longer tell the two files
apart and nothing online is claimed. An *accepted* test site is read on any date, with any clock, because a chain
cannot verify through an expired certificate: that is EXPOSED, and nothing gates it. Where no such control can be
built — on a file that already holds neither root, so there is nothing the test site ought to accept — the site's
own expiry, 3 May 2027, is used instead, and from then a refusal there claims nothing. The file is still fixed
either way. Download it in Safari from
https://wardlatch.tech/mac/ and run `bash ~/Downloads/wardlatch-fix-macos.sh`, or deploy it as a root
script from Jamf, Kandji or Intune. On macOS every run prints a line starting SAFE, EXPOSED or UNKNOWN, from the
script's first command on, and exits 0 only after a SAFE line, 1 only after an EXPOSED one, and 2 otherwise (the
exit-code table is on the Mac page). A run stopped by a signal whose default is to end a process is included and
exits 2: a Ctrl-C (INT), a Ctrl-\ (QUIT), a hangup or a termination (HUP, TERM), a timeout (ALRM), a CPU limit (XCPU),
and ABRT, PIPE, XFSZ, VTALRM, PROF, USR1 and USR2. A fault signal (ILL, TRAP, EMT, FPE, BUS, SEGV or SYS) or `kill -9`
ends it with no line, and a run whose standard output is closed, or whose line can't be written (a log on a full
volume), ends with exit 2 and no line to read. If `/etc/ssl/cert.pem` is a
symbolic link, it changes nothing and prints the command that fixes the file the link points to instead:
`WARDLATCH_CERT_FILE='<that file>' bash '<the script>'`. It prints that command only when the file's name is plain
(letters, digits, spaces and `/ . _ + @ , : = ~ % -`); otherwise it says the name holds characters it doesn't print,
and to set `WARDLATCH_CERT_FILE` to that file once you have checked its name.

## Privacy

Wardlatch runs on your machine. It sends nothing anywhere: no telemetry, no results, no machine details. The only
network traffic is TLS connections to the incident's public test hosts and two control sites (the advisory's own
page, and a self-signed test site for containers), and your own container engine, wherever the current docker context points, or a local socket `DOCKER_HOST` names (`--no-containers` skips it; a
remote `DOCKER_HOST` is not followed, since whoever starts Wardlatch can set it to any host). If you use a proxy, the
probes are given it as your own programs are: `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` (in either
case), and the curl probe also uses a proxy your curl start-up file names, so a runtime that uses one
connects to the proxy, not to the test host. The curl probe reads your
curl start-up file (`~/.curlrc`) as your own curl does, because a line in it can change what curl trusts, so a header
you set there goes to the test hosts too, as it does with every request your curl makes. It changes nothing on your system; each result comes with the fix
for you to apply. What it can and can't promise, and why: [ASSURANCE_CASE.md](ASSURANCE_CASE.md).

## Reference

| Option | |
|---|---|
| *(none)* | Check this machine against every current incident. |
| `--incident <id>` | Only that incident; repeat it for several. `--list` prints the ids. |
| `--paths <folder>` | Where to look for Python environments, git repositories, lockfiles and WordPress sites; repeat it for several. Default: `~/Development`, `~/code`, `~/src`, `~/projects`, `~/Projects`, `~/dev`, `~/work`, `~/Sites`, `/var/www`, `/srv/www` and `/Library/WebServer/Documents`. A folder given here that isn't there, or isn't a folder, is an UNKNOWN line. Checks that read fixed places (GitLab's and Plex's version files, the programs on `PATH`) don't search it, and their all-clear says so by name. On every other check a folder given here is always searched, and when it is a virtual environment, its `lib` or `site-packages` folder, a `wp-content` or plugins folder (Bedrock's `app/plugins` included), or the folder of one of the plugins an incident lists (with its main file or without), it is examined as that too: the trust check probes that environment's `certifi`, the LiteLLM check reads its `site-packages`, and the WordPress check reads those plugins. |
| `--no-containers` | Skip Docker and Podman: running containers, and the local image list. |
| `--json` | Machine-readable output instead of lines (below). |
| `--reach` | Instead of the incident checks: which guarded data and credential files a program started from this terminal could open now. Opens and closes each place on a fixed list; reads nothing, lists no folder, sends nothing. Lines are `reachable`, `blocked`, `not there`, `could not tell` or `not applicable`; exit code 0 whatever it finds. Takes `--json` and no other option. Not a malware scan. [docs/REACH.md](docs/REACH.md). |
| `--list` | The incidents it knows: id, date, title. |
| `snapshot` | Print a JSON fingerprint of the tracked programs now (SHA-256, the version each reports, the byte-marker verdict); writes nothing — redirect it to a file before and after an OS update. [docs/DIFF.md](docs/DIFF.md). |
| `diff <before> <after>` | Compare two snapshots and say which programs changed. For Apple's curl, the one program with a byte-marker check, it also says whether the fix it looks for arrived (FIX LANDED, INCOMPLETE PATCH, REGRESSION). |
| `-h`, `--help` | Usage. |

An unknown option, or `--paths` or `--incident` without a value, stops with exit code 2 before anything runs.

Each line starts with a status: `SAFE`, `EXPOSED` (with the fix under it), `UNKNOWN` (could not be tested, with the
reason) or `REVIEW` (something to look at, such as a new workflow file or plugin folder). The exit code is **1** if
anything is exposed, otherwise **2** if anything could not be tested, otherwise **0**. Review lines never change it.
A folder it can't open is could-not-be-tested whoever owns it, and no all-clear is printed beside it (the quick look round
the home folder leaves out `~/.Trash` and, in `~/Pictures`, `Photo Booth Library` and `*.photoslibrary` when they refuse with
EPERM, and so does a link to any folder that does on a Mac, and the line under the result names them, says how many items went unsearched, and how to search them; one that
holds nothing is proven empty from its own metadata and isn't mentioned): a person's
folder (it could hold their projects) gets a line of its own, and the folders a service owns (a database's data,
certbot's keys) are grouped into one line per check (`15 folders owned by service accounts, not searched`), with each
folder's error, mode and owner under it and the advice to run Wardlatch with sudo to include them. A folder
the system refuses with EPERM is could-not-be-tested whoever owns it, and its line gives the error, the folder's mode
and its owner. On macOS the commonest cause is privacy protection (Desktop, Documents, Downloads, iCloud), which
allowing your terminal Full Disk Access (System Settings → Privacy & Security) may lift; a sandbox the run is inside,
or a security tool, refuses the same way, sudo may not lift it, and the line doesn't claim to know which it was. A
folder whose full path is longer than the system lets a program open (ENAMETOOLONG) is could-not-be-tested too.

The checks that search folders go a fixed depth below each folder searched: 5 levels for WordPress sites, virtual
environments and the trust check, 4 for git repositories (the workflow, committed-keys and header checks), 10 for
lockfiles (which skips `node_modules` and `.git`). A folder at
that depth that holds more to walk is could-not-be-tested: one UNKNOWN line per check (`1 folder past the depth
limit`, or how many) names those folders, and `--paths` with a folder nearer to them includes them. Each walk also
skips folders by name: the WordPress walk `node_modules`, `.git` and `.venv`; the repository walk `node_modules`,
`.venv` and `venv`; the virtual-environment and trust walks `node_modules` and `.git`, and, inside a virtual
environment they go into, its own package folders (`site-packages` or `dist-packages` beside its `pyvenv.cfg`, in its
`lib`, `lib64` or `Lib` folder, or one level below that, under those names or any spelling this disk opens them by),
which are checked with the environment
(for the incident's files, and for its certifi) rather than searched for other environments; the rest of a virtual
environment, its `bin`,
`share` and `etc` included, is walked like any folder; and all of them macOS's own Library folders. Every all-clear
that rests on such a walk names them on the line under it (`folders named node_modules or .git, and macOS's own
Library folders, are not searched; inside a virtual environment the walk goes into, its own package folders (…) are
checked with the environment, not searched for other environments`), and the trust check, which has no all-clear,
says so under its rows. The repository walk also stops at each repository it finds, so a repository inside another one
(a clone in an ignored folder, for example) is not checked by the workflow, committed-keys or header checks, and the
line under their all-clear says so (`a repository inside another repository is not looked for: pass --paths with it to
include it`); given with `--paths`, it is checked. A link whose target this run can't reach is could-not-be-tested too, since it may lead to a folder. A link to a folder elsewhere is not followed; it is
could-not-be-tested unless the same walk went through the folder it points to, at least as deep as following the link
would have. A link to a virtual environment has that environment's own packages checked through it, and is
could-not-be-tested on the same terms, since nothing else in it is searched.

`--json` prints one object: `{ tool, version, incidents: [{ id, title, advisory }], results: [...] }`. Each result
has `incident`, `status` and `kind` (`node`, `curl`, `python`, `macos-system`, `container`,
`containers` when an engine can't be asked or a `DOCKER_HOST` isn't followed, `runtimes` when a trust check found nothing to test,
`environment` when a trust setting couldn't be given to the probes, `search` for a folder the trust check couldn't open,
`home` when a sudo user's home folder wasn't found, `binary`, `install`, `bundled`, `header`, `workflow`, `secret` or `wordpress`; a `bundled` row has `what` (`node`, `bun`, `python` or `library`), `file`, `owner` (the Python packages whose install record lists it), `label` (a library's name, or its distribution package and version), `via` (the library it links, when that decided), `version` (a Node.js release found in a node, for the wording only) and `dir` (the site-packages folder); a virtual environment's certifi is kind `curl` with `certifi` and `env`, and the bundle `REQUESTS_CA_BUNDLE` names is kind `curl` with `caVar` and `bundle`; a WordPress row has `site`, and `plugins` when that site has more than one plugins folder; a container engine that is installed but not running is a REVIEW row with `engine` and `notRunning`; an untested Linux bundle is kind `curl` with `system` and `bundle`), the fields of that kind (such as `bin`, `version`, `trusted` and `tested` for a
trust probe, or `file`, `line`, `type` and `masked` for a key), `reason` when it is UNKNOWN, and `fix` when there is
something to do. A SAFE row has `searched`, what it looked at; `notSearched`, the folder names its walk skips, when it
rests on one. The folders a service owns that couldn't be opened are one UNKNOWN row of the check's own kind (`install`
for the LiteLLM check, for example) with `what` (`service folders`), `paths`, and `folders`, which lists each with its
`path`, `code`, `basis` and `remedy`. An UNKNOWN row for a folder the system refused, or whose path was too long, has `path` and `code` (`EPERM` or `ENAMETOOLONG`),
and an EPERM row also has `basis` (the error, the mode and the owner); a depth-limit row has `what` (`depth limit`)
and `paths`.

```
npx wardlatch@latest --json          # for CI and scripts
npx wardlatch@latest --incident emudhra-2026-10 --no-containers
npx wardlatch@latest --paths ~/code --paths /srv/www
```

## Feedback, contributing, security

- Bugs, wrong results and ideas: [issues](https://github.com/deimos-hq/wardlatch/issues).
- Changes: [CONTRIBUTING.md](CONTRIBUTING.md) (pull requests, sign-off, a test with every change).
- A vulnerability: report it privately, as [SECURITY.md](SECURITY.md) explains, not in an issue.
- How it works inside: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). What changed: [CHANGELOG.md](CHANGELOG.md).
  Where it is going: [ROADMAP.md](ROADMAP.md). Who decides: [GOVERNANCE.md](GOVERNANCE.md).
  [Code of conduct](CODE_OF_CONDUCT.md).

To work on it: `git clone`, then `npm test`. Nothing to install.

## Incidents

`npx wardlatch@latest` checks all of them; `--incident <id>` checks only the ones named. An incident whose CVE is in
CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) prints
CISA's dates under its title (and `--json` carries them); Wardlatch never fetches the catalog, they are copied into the
incident file before a release.

- `purevpn-mac-2026-12`: PureVPN for Mac up to 7.2.1, whose root helper (`com.purevpn.macapp.HelperTool`) accepts a connection from any program on the Mac and runs commands for it as root (CVE-2026-150717, [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-150717)). PureVPN has published no fix and, the record says, did not respond. Reads the app's Info.plist in /Applications and ~/Applications (up to 7.2.1 EXPOSED, newer could not be tested) and looks for the helper in /Library/PrivilegedHelperTools, which stays after the app is deleted (could not be tested: it carries no version). Never starts PureVPN or connects to the helper.
- `react2shell-2025-12`: React2Shell, unauthenticated remote code execution in React Server Components (CVE-2025-55182, in CISA's catalog since 5 Dec 2025, used by ransomware): `react-server-dom-webpack`, `-parcel` and `-turbopack` 19.0.0, 19.1.0, 19.1.1 and 19.2.0 ([GHSA-fv66-9v8q-g76r](https://github.com/facebook/react/security/advisories/GHSA-fv66-9v8q-g76r)), and `next` 15.x before 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8 or 15.5.7 and 16.0.x before 16.0.7 ([GHSA-9qr9-h5gf-34mp](https://github.com/vercel/next.js/security/advisories/GHSA-9qr9-h5gf-34mp)), pinned in a lockfile.
- `vite-2026-12`: Vite from 4.0.0 to before 6.4.6, 7.3.8, 8.1.7, 8.2.6 or 8.3.7, and vite-plus through 1.5.0, pinned in a lockfile: anyone who can reach a dev server can inject code through crafted module identifiers and run it on that machine (CVE-2026-140097, [GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7); CISA lists it as exploited since 11 Dec 2026). On 12 Dec `npm audit` did not report it, so the ranges are Vite's own. 8.2.5 was never published to npm, so on that line the first fix is 8.2.6. Reads the version a lockfile pins; never contacts a dev server.
- `solarwinds-whd-2026-12`: SolarWinds Web Help Desk 12.8.7 and earlier, unauthenticated code execution through AjaxProxy deserialization (CVE-2025-26399, CVSS 9.8, [SolarWinds](https://www.solarwinds.com/trust-center/security-advisories/cve-2025-26399); CISA lists it as exploited, with ransomware use, since 9 Mar 2026). Fixed by 12.8.7 Hotfix 1, which no documented file records, so 12.8.7 itself is REVIEW, never SAFE. Reads only the install folders SolarWinds' guides name on Linux and macOS.
- `teamviewer-2026-12`: TeamViewer's bulletin [TV-2026-1017](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/) (7 Dec 2026), a chain of flaws that runs code over the network (CVE-2026-125690, CVSS 10.0), fixed in 15.84.7 and on older lines in 15.64.12, 14.7.48883 and 13.2.154024 (macOS) or 13.2.154025 (Linux). TeamViewer says it has seen no exploitation and CISA does not list it. Reads the installed version (Info.plist on a Mac, dpkg's record on Debian and Ubuntu); never starts or contacts TeamViewer.
- `cpython-ssl-2026-12`: two flaws in Python's ssl module where a missing input passes: `SSLContext.wrap_bio()` with no hostname checks none (CVE-2026-19553, [PSF-2026-44](https://osv.dev/vulnerability/PSF-2026-44)), and `ssl.get_server_certificate()` checks the chain but never the host (CVE-2026-19552). Apple patches its own Python 3.9 without changing the version, so Wardlatch asks each trusted Python directly, offline (memory buffers only, no connection), with a control call that must succeed, and lists every copy it did not run.
- `claude-desktop-2026-09`: Claude Desktop on macOS from 1.1.3918 to before 1.15962.0, where opening a file from a Cowork folder could run commands on the Mac ([GHSA-v234-4jrq-mgg6](https://github.com/anthropics/claude-code/security/advisories/GHSA-v234-4jrq-mgg6), 25 Sep 2026, High, no CVE). Reads the installed version; never starts Claude.
- `docker-desktop-2026-10`: Docker Desktop on a Mac before 4.97.0 writes third-party API keys and OAuth tokens in clear to its logs and diagnostics bundles (CVE-2026-114409; [Docker's announcements](https://docs.docker.com/security/security-announcements/), 26 Oct 2026; not in CISA's catalog). Logs written before the update can remain, so at or past 4.97.0 Docker's log folder is listed by file name and date only, never by contents. Never starts Docker.
- `mcp-python-2026-10`: the MCP Python SDK before 1.30.0 or 2.2.0, and FastMCP 4.0.0 to 4.1.1: a bearer token for another server accepted (CVE-2026-116684, [GHSA-w4fh-qvv9-3v23](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-w4fh-qvv9-3v23)), credentials sent across redirects (CVE-2026-116685), and a client secret sent to an authorization server an untrusted MCP server advertises (GHSA-vqqp-x5qm-5qp4). Two of the fixes are settings that stay off until you set them, so a fixed version alone is not SAFE. None is in CISA's catalog.
- `starlette-2026-06`: Starlette before 1.0.1, where a malformed Host header makes `request.url.path` differ from the path routed, so checks made on `request.url` can be bypassed (CVE-2026-48710, [GHSA-86qp-5c8j-p5mr](https://github.com/Kludex/starlette/security/advisories/GHSA-86qp-5c8j-p5mr); CISA lists it as exploited since 2 Sep 2026). Python MCP servers served over HTTP carry a Starlette. Reads `starlette` dist-info folders and the version a project's lockfile pins; never starts Python.
- `xcode-2026-10`: Xcode before 27.2: CoreDevice could let an app read arbitrary files through a symlink (CVE-2026-112605) and Instruments had an authorization issue (CVE-2026-112602), per [Apple's notes](https://support.apple.com/en-us/149589) (29 Oct 2026); below 27, Xcode 27's two sandbox-escape fixes too. None is in CISA's catalog. Reads each Xcode's own `version.plist` in /Applications and ~/Applications.
- `deno-2026-06`, `terraform-2026-08`, `setuptools-2026-07`: the three tools CERT/CC's
  [VU#604762](https://kb.cert.org/vuls/id/604762) (16 Nov 2026) names with a fixed version, where a Mac's disk opens one
  file for two spellings of its name (ß and ss, another case, NFC and NFD) and the tool compared the bytes. Deno before
  2.7.14: a `--deny-*` rule misses the other spelling (CVE-2026-49401); Terraform built with go-slug before 0.18.3
  (Terraform 1.15.9 and 1.16.0 have 0.18.3): a `.terraformignore` rule misses it and the file is uploaded
  (CVE-2026-14978); setuptools before 83.0.0: a `MANIFEST.in` exclusion misses it and the file is packed into the sdist
  (CVE-2026-59890). Read without running anything: Deno from Homebrew's keg, or from the version compiled into the
  program (mise's and asdf's `bin/deno`, `~/.deno/bin/deno`), never from a folder's name; Terraform from the go-slug
  line in its own module list; setuptools from its `.dist-info` folder.
  Below the fix on a Mac is EXPOSED; the flaws are a Mac's only, so Linux is SAFE (Deno, Terraform) or adds no row
  (setuptools). None is in CISA's catalog. [docs/PATTERN-IDENTITY-EQUIVALENCE.md](docs/PATTERN-IDENTITY-EQUIVALENCE.md)
  has the pattern behind them.
- `linux-kernel`: the Linux kernel on Ubuntu, against Ubuntu's own fixes for the kernel flaws it rates high or critical (or CISA lists as exploited) published in the last six months, in every standard release from 16.04 to 26.10 and every kernel flavour Ubuntu builds ([Ubuntu's notices](https://ubuntu.com/security/notices); data from [OSV's Ubuntu archive](https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip), regenerated by `scripts/coverage/ubuntu-data.mjs`). Reads `/etc/os-release`, `/proc/version_signature` (the running kernel as Ubuntu built it) and dpkg's database; runs nothing. Below a published fix is EXPOSED, with the version needed, the exploited flaws first, and a note when a fixed kernel is installed but not running yet. Every fix in, but flaws Ubuntu lists with no fix yet: REVIEW. Another distribution, Ubuntu Pro's kernels, or a kernel Ubuntu did not build: UNKNOWN. Not Linux: SAFE.
- `ubuntu-packages`: the packages of a desktop or developer machine on Ubuntu (OpenSSL, GnuTLS, glibc, sudo, polkit, OpenSSH, systemd, curl, git, Python, libarchive, NSS, libxml2, Firefox and others), their installed source versions from dpkg's database against Ubuntu's fixes for the flaws it rates high or critical. Snaps, Flatpaks and programs installed outside apt are not read.
- `pyca-cryptography-2026-03`: pyca/cryptography 42.0.0 to 46.0.5, where a CA's DNS name constraint was checked against the certificate's names but not the name being verified (CVE-2026-34073, [GHSA-m959-cc7f-wv43](https://github.com/pyca/cryptography/security/advisories/GHSA-m959-cc7f-wv43), fixed in 46.0.6; not in CISA's catalog). Read from each Python environment's `cryptography-<version>.dist-info` folder; runs no Python. In the range: EXPOSED. A distribution's own `python3-cryptography` keeps its old version after a backport, so check its notice.
- `litellm-2026-11`: LiteLLM below 1.84.0, three flaws in its proxy from its own advisories: a guardrail sandbox escape to code execution (CVE-2026-40217, from 1.81.8; CISA lists it as exploited), any made-up Bearer token opening an MCP session (CVE-2026-59822; exploited), and command execution through the MCP stdio test endpoints (CVE-2026-42271, 1.74.2 to before 1.83.7; exploited). Read from `litellm-<version>.dist-info`; each version is told only the flaws its range has. CVE-2026-40217's advisory gives 1.83.10 in its data and 1.83.11 in its text, so 1.83.10 is EXPOSED. LiteLLM in a Docker image is not read.
- `langflow-2026-08`, `ray-2026-08`, `mlflow-2026-08`: three Python tools with flaws CISA lists as exploited, from their advisories and CVE records. Langflow before 1.10.1: an unauthenticated superuser token chained to code execution (CVE-2026-9198, from 1.0.0), code execution through the validate endpoint (CVE-2026-0770, through 1.7.3; no fixed release named), and running another user's flows (CVE-2026-55255, before 1.9.1). Ray before 2.52.0: a web page opened in Firefox or Safari can run code through Ray's unauthenticated job API by DNS rebinding (CVE-2025-62593). MLflow 3.10.0 to before 3.15.0: an unauthenticated caller can make the tracking server fetch internal addresses and read the answer (CVE-2026-64849). Read from each environment's `.dist-info`; each version is told only the flaws its range has.
- `malicious-packages`: npm and Python lockfiles (package-lock, npm-shrinkwrap, yarn, pnpm, uv, poetry, pylock, Pipfile.lock,
  requirements) against OSV's malicious-package records (OpenSSF's data: typosquats, hijacked releases, malware
  from the start) published since 1 Jan 2026 (the list never drops a name): 16,868 npm and 1,950 PyPI names. A listed release, or any release of
  a package listed in every release, is EXPOSED; another release of a listed name is REVIEW, never SAFE. Generated by
  `scripts/coverage/malicious-incident.mjs`; reads lockfile text only, never node_modules or a registry.
- `ghsa-critical`: the same npm and Python lockfiles against GitHub's advisories published since 1 Jan 2026 that
  GitHub rates critical or whose CVE CISA lists as exploited: 278 npm and 161 PyPI packages from 700 advisories. A pin
  inside an affected range is EXPOSED, naming the advisory and its fix; a pin that is not a plain release is UNKNOWN.
  Advisories rated high or lower are not checked (use `npm audit` or `pip-audit`). Generated by
  `scripts/coverage/ghsa-incident.mjs`.
- `chrome-releases`: the installed Google Chrome (Info.plist on a Mac, dpkg's record on Debian and Ubuntu) against
  every flaw Google's desktop release notes in the coverage window rate critical or say is exploited, 151 of them, each
  by its first fixed build on Chrome's release line. A Chrome missing any is EXPOSED and the flaws are named; a build on
  a line Google's notes don't place after a fix is REVIEW; a fixed Chrome is REVIEW until it is relaunched. Flaws rated
  high or lower are not checked (Chrome's updater fixes them in the same builds). Generated by
  `scripts/coverage/chrome-incident.mjs`.
- `gitlab-releases`: a self-managed GitLab (its version files under /opt/gitlab, or a self-compiled /home/git/gitlab)
  against every flaw GitLab's patch releases in the coverage window score 9.0 or more or rate Critical, by GitLab's own
  Impacted Versions and the backports it named later. A version in an affected range is EXPOSED and the flaws are
  named; a self-compiled GitLab at the fix is REVIEW, since it brings its own Ruby and git. GitLab in Docker or
  Kubernetes, the AI Gateway and GitLab Runner are not read. Generated by `scripts/coverage/gitlab-incident.mjs`.
- `strapi-2026-10`: `@strapi/strapi` from 3.2.1 to before 4.8.0 pinned in a lockfile (CVE-2023-22894, [GHSA-jjqf-j4w7-92w8](https://github.com/advisories/GHSA-jjqf-j4w7-92w8)): an unauthenticated caller could work out administrators' private fields by filtering on them and take over the admin account. CISA added the 2023 flaw to its catalog of exploited flaws on 8 Oct 2026. Strapi 3's unscoped `strapi` package is not named by the advisory and not read.
- `tomcat-2026-08`: Apache Tomcat 11.0.20, 10.1.53 and 9.0.116, and no other release, where the cluster EncryptInterceptor could be bypassed (CVE-2026-34486; CISA lists it as exploited). Read from the folder Homebrew installed `tomcat`, `tomcat@10` or `tomcat@9` into; runs nothing. Only those three releases are EXPOSED (an older Tomcat is outside this flaw). Tomcat installed other ways is not read.
- `gitea-2026-08`: Gitea 1.17.0 to before 1.27.1, where anyone who can write to a repository (with open registration, anyone) can run commands on the server through the diffpatch endpoint (CVE-2026-60004; CISA lists it as exploited). Read from the folder Homebrew installed Gitea into; a server's downloaded binary, package or container is not read (check it with `gitea --version`).
- `teamcity-2026-08`, `kestra-2026-09`: two servers usually run from images, each with a flaw CISA lists as exploited. TeamCity before 2026.1.3 and 2025.11.7: unauthenticated code execution through the agent polling protocol (CVE-2026-63077). Kestra OSS before 1.0.45 and 1.3.21: authentication skipped on any API path ending in `/configs` (CVE-2026-49869). Each local image of `jetbrains/teamcity-server` or `kestra/kestra` is judged by the release its tag names (a rule, `dockerVersions`); a tag that names none, such as `latest`, is REVIEW. Installs from an archive or jar are not read.
- `teamcity-2026-12`: TeamCity before 2026.1.7, 2026.2.3 and 2026.3, where an unauthenticated attacker could take over an authorized build agent (CVE-2026-136858; CISA lists it as exploited). Judged from the tag of each local `jetbrains/teamcity-server` image, as `teamcity-2026-08` is. JetBrains' security patch plugin fixes 2021.2 and later without changing the version, and the image can't show it, so those releases below the fix are REVIEW, not EXPOSED; before 2021.2 is EXPOSED.
- `apple-audio-2026-08`: macOS Audio flaw CVE-2026-65339, "An app may be able to leak sensitive user information" (Apple's words), fixed in macOS Tahoe 26.6.2 (17 Aug 2026) and Sequoia 15.8 (14 Sep 2026), by the [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-65339) and Apple's notes ([26.6.2](https://support.apple.com/en-us/148281), [15.8](https://support.apple.com/en-us/149043)). Reads `ProductVersion` and `ProductBuildVersion` from `/System/Library/CoreServices/SystemVersion.plist`; runs nothing. Below the fix on its own line is EXPOSED; at or past it, or macOS 27, SAFE; Sonoma 14 and older, a beta, a build that can't be read, or a version that can't be placed, UNKNOWN. iPhones and iPads, which the CVE also affects (fixed in iOS and iPadOS 26.6.1 and 18.7.11), are not checked, and the output says so. CISA's catalog (2026.11.13) does not list it.
- `gpustack-2026-11`: GPUStack before 2.2.0, CVE-2026-102895: a request from a source it takes for loopback (a reverse proxy, or an `X-GPUStack-Real-IP` header) became the built-in administrator ([GHSA-gj9m-f8ph-pmhr](https://github.com/gpustack/gpustack/security/advisories/GHSA-gj9m-f8ph-pmhr)); CISA added it to its catalog on 9 Nov 2026, due 12 Nov. Reads the `gpustack-<version>.dist-info` folders in the site-packages folders it searches (as for LiteLLM); never starts Python. Below 2.2.0 is EXPOSED for that flaw. 2.2.0 up to 2.3.1 is EXPOSED too, fixed in 2.3.1: GPUStack's advisory GHSA-gjf9-3p3r-9h9c (critical, 11 Nov 2026), in which evaluating a model's configuration runs the repository's Python in the server, which CISA's catalog does not list. Docker images aren't read.
- `git-2026-11`: Git's fixes of 10 Nov 2026 for six CVEs, among them CVE-2026-111760, code execution on a recursive clone, in 2.56.1 and the backports 2.55.1, 2.54.1, 2.53.1, 2.52.1, 2.51.3 and 2.50.2 ([GitHub](https://github.blog/open-source/git/git-security-vulnerabilities-announced-7/)). Reads Homebrew's git from the keg its `opt/git` link names, Apple's git (Command Line Tools and Xcode) from the `x.y.z (Apple Git-n)` string in the program file's bytes, and dpkg's record of `git`; never runs git. Homebrew's below its line's fix is EXPOSED. Apple's below it is read from its own bytes, because Apple backports fixes without changing the number: the fixes for CVE-2026-113408 and CVE-2026-114466 each add a message (in every fixed release and no unfixed one), so an Apple git without either, beside a message every git carries, is EXPOSED; with both, it is a REVIEW line, since the fix for CVE-2026-111760 adds no message to look for. A distribution's below the fix is a REVIEW line, since it backports too. CISA's catalog (2026.11.10) lists none of them.
- `claude-code-2026-11`: Claude Code before 2.1.251 on macOS, CVE-2026-88968: code in Claude Code's Bash sandbox could race the Edit tool through a symbolic link and write outside the workspace ([GHSA-5xjx-9qx6-jcrv](https://github.com/anthropics/claude-code/security/advisories/GHSA-5xjx-9qx6-jcrv)). Reads, without running `claude`: the native installer's link `~/.local/bin/claude` and its versions folder, npm's global `package.json`, Claude Code's own legacy local install (`~/.claude/local`), bun's and pnpm's global folders, Homebrew's cask folder and editor extension folders. The copy that runs below 2.1.251 is EXPOSED; an old copy left in the versions folder, or an editor extension's own copy, is a REVIEW line. Off a Mac it says the flaw does not apply. CISA's catalog (2026.11.10) does not list it.
- `vscode-2026-11`: Visual Studio Code before 1.145.3: Microsoft's 16 advisories of 10 Nov 2026, three of them remote code execution through MCP servers (CVE-2026-120779, CVE-2026-114171, CVE-2026-119983; [GHSA-66hq-jw93-462h](https://github.com/microsoft/vscode/security/advisories/GHSA-66hq-jw93-462h)). Reads the installed version from VS Code's `Info.plist` (`/Applications`, `~/Applications`, and Insiders in `/Applications`) or dpkg's record of `code`; never starts VS Code. Below 1.145.3 is EXPOSED; at or past it a REVIEW line, since a window left open from before an update keeps the old version. Cursor, Windsurf, VSCodium and other editors built on VS Code aren't checked. CISA's catalog (2026.11.10) lists none of them.
- `macos-2026-11`: macOS against Apple's latest security releases (27.3.1, 26.7.5 and 15.8.5, 21 Dec 2026, an out-of-band emergency update; Sonoma's last was 14.8.10, 21 Dec 2026, per [Apple's index](https://support.apple.com/en-us/100100)) and the fixes for three Apple flaws in CISA's catalog: CVE-2026-86950 (fixed in 26.7.1 and 15.8.1), CVE-2026-65400 (27, 26.6.1, 15.7.9, 14.8.9) and CVE-2024-27834 (14.5). Apple's December 2026 releases fixed more, among them CVE-2026-113929 (syslogd), CVE-2026-145393 (CUPS) and, on 21 Dec, CVE-2026-114015 (a BoringSSL certificate check). Wardlatch does not test for these one by one: it compares the installed macOS version with Apple's latest, so a Mac behind it reads REVIEW, not EXPOSED. Reads `ProductVersion` from `/System/Library/CoreServices/SystemVersion.plist`; runs nothing. Below one of those fixes is EXPOSED; past them but below the line's latest release, REVIEW; any Sonoma 14, and macOS 13 or older, REVIEW, because Apple ships them no more updates and does not say they are affected; at or past the latest, SAFE, on a release build only: a beta (its build ends in a lowercase letter) or a build it can't read is a REVIEW line. A SAFE also needs Wardlatch's list of Apple's releases (read from Apple's index on 21 Dec 2026) to be 30 days old or less, counted from the later of the clock and the dates of files macOS rewrites when it updates; an older list, or a clock behind those files (set back by an unknown amount), is a REVIEW line, since Apple may have shipped a newer release. A release of Wardlatch with a fresh list puts it right. Off a Mac it says there is nothing to check.
- `rpg-stealer-2026-12`: RPG Stealer, Mac malware that poses as a Chrome update and gets in when someone pastes a command from a web page into Terminal ([Jamf Threat Labs, 29 Dec 2026](https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/)). Reads files only: the paths Jamf names are `EXPOSED`; a LaunchAgent in the home folder with an Apple name on a program outside Apple's folders, one program in `~/Library` handed the path of another, or the agent's two state files under another folder name are `REVIEW`, because a new build can change its names. No signs found is not proof that a Mac is clean.
- `claude-code-extension-2026-10`: the tampered Claude Code extension builds 2.1.312 and 2.1.313 that Cursor's VS Code Extension Marketplace served on 29 Oct 2026 (about 2:27am to 1:35pm PT), which try to add an attacker's SSH key, open a reverse SSH tunnel and keep it running with a LaunchAgent ([Cursor's notice](https://cursor.com/blog/claude-code-extension-security-notice)). Reads files only, against Cursor's indicators: each editor's `anthropic.claude-code-*` extension folder (`extension.js` by its SHA-256 and the two strings Cursor names), cached extension packages by Cursor's VSIX hashes, `~/.ssh/authorized_keys` for the attacker's key by the key itself and its fingerprint (not its comment), `~/Library/LaunchAgents/com.apple.sysmond.plist`, `~/.config/.smt` and `.smtk`, and the tunnel key in the temp folders. Any of them found is EXPOSED, with the clean-up steps (uninstalling the extension is not enough); a 2.1.312 or 2.1.313 folder with none of them is REVIEW. Running tunnels, the Linux crontab line and Windows are not checked. No CVE was assigned; CISA's catalog does not list it.
- `react-rsc-2026-11`: React Server Components CVE-2026-126187, remote code execution in the npm packages `react-server-dom-webpack`, `react-server-dom-parcel` and `react-server-dom-turbopack`, versions 19.0.0 through 19.0.8, 19.1.0 through 19.1.9, 19.2.0 through 19.2.8 and 19.3.0, fixed in 19.0.9, 19.1.10, 19.2.9 and 19.3.1 ([React's advisory](https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3)); and `next` 16.0.0 through 16.4.0, fixed in 16.4.1, by Next.js's own advisory ([GHSA-673q-mjm6-r5xr](https://github.com/vercel/next.js/security/advisories/GHSA-673q-mjm6-r5xr), no CVE number). Reads the lockfiles under the folders searched (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`) as text; runs and imports nothing from a project and asks no registry. A lockfile it can't read, a canary or pre-release build, and Bun's lockfiles are UNKNOWN. It says what a lockfile pins, not what is installed or running. CISA's catalog (2026.11.10) does not list it.
- `screenconnect-2026-09`: the ConnectWise ScreenConnect client before 26.6.5, CVE-2026-84869, files transferred and run in a remote session without the host's confirmation ([ConnectWise's bulletin](https://www.connectwise.com/company/trust/security-bulletins/2026-09-08-screenconnect-bulletin), 8 Sep 2026; CISA KEV since 11 Sep 2026). The flaw is in the client, the host client a technician runs and the access agent, and ConnectWise says servers are not affected, so upgrading the server alone does not fix a machine. Reads the `Info.plist` of `ScreenConnect Client*.app` and `connectwisecontrol-*.app` in `/Applications`, `~/Applications` and `/opt`; never starts ScreenConnect. Below 26.6.5 is EXPOSED; at or past it REVIEW (no real bundle has been read by this check yet); a Linux agent folder `/opt/screenconnect-*` UNKNOWN; an agent named for the attacker instance in Huntress's report EXPOSED. Huntress's Windows indicators are not checked.
- `forticlient-2026-11`: Fortinet FortiClient for Mac CVE-2026-121529, an origin validation error in a local API endpoint; FortiClientMac 7.4.0 through 7.4.7 is affected, fixed in 7.4.8, and 8.0 and 7.2 are not affected ([Fortinet's advisory FG-IR-26-194](https://fortiguard.fortinet.com/psirt/FG-IR-26-194), 10 Nov 2026, which says Known Exploited: No). Reads the installed version from `/Applications/FortiClient.app/Contents/Info.plist` (and `~/Applications`); never starts FortiClient. A version at or past the fix is a REVIEW line, not SAFE: no real FortiClient bundle has been read by this check yet, and whether FortiClient can keep running an old version after an update is not known. The 7.2 line is SAFE. A version older than 7.2, which Fortinet's table does not name, is UNKNOWN. FortiClient for Windows is not checked. CISA's catalog (2026.11.10) does not list it.
- `chrome-2026-11`: Google Chrome CVE-2026-125350, a use after free in XML, fixed on 9 Nov 2026 in 157.0.8103.50 (.50 or .51 on Mac and Windows) and in Extended Stable 156.0.8078.96 (Mac and Windows), and CISA added it to its catalog on 10 Nov; Google says "an exploit for CVE-2026-125350 exists in the wild" ([Google](https://chromereleases.googleblog.com/2026/11/stable-channel-update-for-desktop_018223192.html)). Reads the installed version from Chrome's `Info.plist` (`/Applications`, `~/Applications`) or dpkg's record of `google-chrome-stable`; never starts Chrome. A fixed install is a REVIEW line, since a Chrome left open since it updated runs the old version until it restarts; a Chrome on a newer line (158 and later) is a REVIEW line that says Google's notes don't list the fix for it. On a Mac it also reads Brave (fixed in 1.99.56) and Vivaldi (fixed in 8.3.4191.35) the same way, and Microsoft Edge, which is always a REVIEW line because Microsoft has named no fixed Edge for Mac. Opera, Arc, Chrome's other channels and Chrome from snap, Flatpak or an RPM aren't checked.
- `sshole-2026-11`: SSHole, CVE-2026-123158: sshd before OpenSSH 10.6p2 on Linux with musl libc and without PAM, such as Alpine, accepts a very long password for an account with no password set, once another account has a `$5$` or `$6$` password hash ([Alpine's advisory](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/), [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-123158), [OpenSSH 10.6p2](https://www.openssh.org/releasenotes.html#10.6p2); CISA added it to its Known Exploited Vulnerabilities catalog on 9 Nov, due 12 Nov). On Linux it reads files only, and never runs or connects to sshd: musl or not, Alpine's package database judged against Alpine's fixed builds (Alpine backported the fix, so the upstream number alone is not the test), sshd's settings (`Include` and `Match` blocks too), `/etc/shadow` when it can be read (counts only, never a name or a hash), and whether a running sshd started before the fixed program was installed. A fixed package is SAFE when no sshd started before it is still running. An unfixed one is EXPOSED, or REVIEW where something Alpine's advisory says the flaw needs was read as missing (password logins off, the PAM build with `UsePAM yes`, no account the flaw can use); what it couldn't read is named on the line. A version it can't read, an sshd apk didn't install, or an sshd on glibc that may be built against musl, is UNKNOWN. Containers and images aren't checked.
- `emudhra-2026-10`: eMudhra intermediate CA compromise, 20 Oct 2026 ([advisory](https://emudhra.we-have-a-problem.com/)). Eight CA keys, six of them TLS, in 12 certificates. Real TLS probes per runtime, plus cloudflared (fixed in 2026.10.2) and the Go toolchain (1.27.3 / 1.26.10). The incident file also carries the seven keys a bundle must not hold besides the two withdrawn roots: the six compromised TLS intermediate keys and `emSign Root TLS CA - G3`'s own, which the Mac fix matches by key so that both of that CA's certificates — the cross-signed one the advisory's hosts serve and the self-signed copy — are covered at once.
- `ovhcloud-cli-2026-10`: OVHcloud CLI v0.11.0 to v0.15.0 swapped for a secret-stealer on 19 Oct ([OVHcloud's advisory](https://github.com/ovh/ovhcloud-cli/security/advisories/GHSA-862f-55f5-vmvw)). Never runs the program: compares the installed file with the five compromised builds OVHcloud published, and looks for the `envchecker-` folder the stealer leaves in the temp directory.
- `php-2026-10`: two critical PHP flaws (CVE-2026-109618 and CVE-2026-109619), fixed on 21 Oct in 8.5.12, 8.4.27, 8.3.36 and 8.2.35 ([report](https://blog.qualys.com/vulnerabilities-threat-research/2026/10/20/php-announces-critical-security-release-for-two-vulnerabilities)). Flags an installed PHP older than its line's fix, or on a line with no fix: `php`, and versioned programs beside it (`php8.1`, `php-fpm8.1`, `php-cgi8.3`) on your `PATH`, in the `sbin` folders, and in macOS Homebrew's `php@*`, Remi, cPanel and Plesk install folders.
- `github-actions-2026-10`: credential-stealing workflow files planted in tens of thousands of repositories since 7 Oct ([report](https://thehackernews.com/2026/10/credential-stealing-github-actions.html)). Lists workflow files added to your local repositories by commits dated on or after 30 Aug 2026 00:00 UTC (git's committer date), to review: the sources say to check from 31 Aug, and the earliest related commit one of them names was made on 30 Aug at 00:30 UTC. Each review line shows the commit, its committer date (in UTC) and its author; a file added more than once in the window (added, deleted and added again) gets a line for each commit that added it, newest first. A change to a workflow file that already existed isn't listed; the check lists added files, as the campaign added them. Every commit on every branch is read, whatever its date, so a commit back-dated on top can't hide the ones beneath it; a workflow whose own commit claims a date before 30 Aug isn't listed, since whoever makes a commit sets its date. A shallow clone is UNKNOWN, wherever its history is cut, since a commit's date can't show that nothing is below the cut: run `git fetch --unshallow` in it first, or in CI check out with `fetch-depth: 0` (`actions/checkout` fetches one commit unless told otherwise). Review lines don't change the exit code.

- `committed-keys-2026-10`: keys committed to code, the lesson of the TiDB Cloud breach ([PingCAP](https://www.pingcap.com/trust-hub/security/security-update-october-2026/)). Scans the files your local git repositories track (not submodules, and not a repository nested inside another one) for cloud keys, private keys, service-account files and GitHub, npm, Slack and Stripe tokens. Private keys kept in DER, the binary form (PKCS #1, PKCS #8, encrypted PKCS #8, SEC1 and DSA), and PKCS #12 key stores are found by their structure, whatever the file is called; a DER certificate holds no secret and is not reported. A finding shows the type, file and line, never the key. Lines marked `secrets-ok`, `gitleaks:allow` or `pragma: allowlist secret` are skipped, and so is a key with a placeholder word right next to it (`example`, `fake`, `dummy`, AWS's documented example key). Current files only: for history, use gitleaks or trufflehog.
- `identity-headers-2026-10`: agents that tell websites who you are (reported 21 Oct 2026: a coding agent sent its user's personal data in HTTP headers because the sites it fetched asked agents to identify their users). Looks for your own name or email, or any email address, in the header settings your tools send with every request: `~/.curlrc` and `~/.wgetrc`, git's `http.extraHeader` and `http.userAgent`, npm's `user-agent`, the headers in coding agents' and MCP clients' config files (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Gemini CLI, Codex, and each repository's `.mcp.json`), and `*_HEADERS` / `*_USER_AGENT` variables. Your name and email are read from your own git config to compare against; they are never printed or sent, and a finding shows the file and header name, never the value. A header that goes to every site (curl, wget, git's global setting) is EXPOSED; one that goes to a single service is REVIEW. A folder the home folder or a variable (`XDG_CONFIG_HOME`, `CURL_HOME`, `NPM_CONFIG_USERCONFIG`) names with a `..` after a link is read both ways: as written, as git, curl and wget read it, and cleaned up as text, as npm and the Node-based agents do. Not covered: an agent that adds your details itself because a page asked it to.

- `wordpress-plugins-2026-10`: Rank Math PRO 3.0.123 shipped with a backdoor (15 to 16 Oct; clean 3.0.124) and stolen UpdraftCentral keys were used to plant backdoor plugins from 18 Oct ([Patchstack](https://patchstack.com/articles/updraftcentral-key-compromise-wordpress-backdoors/)). Finds WordPress installs under the folders searched (and `/var/www`), flags Rank Math PRO 3.0.123 and the attack's indicator, UpdraftPlus before 1.26.13 / 2.26.13, and lists plugin folders added since 18 Oct to review. Run it on the server.
- `wordpress-core-2026-11`: WordPress core's own version against four flaws CISA lists as exploited (CVE-2026-119977, code execution during a core upgrade, 4.7 through 7.1.3; CVE-2026-87902, a chosen local `.php` file included by page-template resolution; CVE-2026-60137 and CVE-2026-63030, the SQL injection pair from 6.8 and 6.9). WordPress back-ports fixes to every line from 4.7, so each site is judged against the fix for its own line, CVE by CVE, from the CVE records. Read from `wp-includes/version.php` as text (the one `$wp_version` line; set twice, set by code, or unreadable: UNKNOWN); no PHP is run. A line older than 4.7 has no fix: EXPOSED. Run it on the server.
- `gitlab-2026-10`: GitLab CVE-2026-110264, unauthenticated code execution on self-managed GitLab, fixed 21 Oct in 19.5.1, 19.4.3, 19.3.6, 19.2.9, 19.1.9, 19.0.10 and 18.11.13 ([GitLab](https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-5-1-released/)). Reads the version from GitLab's own version files; never runs GitLab. Docker and Kubernetes installs aren't checked yet.
- `litellm-2026-10`: LiteLLM 1.107.0 on PyPI and Docker shipped a credential stealer on 21 Oct ([LiteLLM](https://docs.litellm.ai/blog/security-incident-oct-21-2026)). Looks in Python's site-packages for the release record and the files it drops (`cook.pth` and `cook.py` by name, `sitecustomize.py` by SHA-256, and a REVIEW line for any other file of that name), in the temp folders for its markers, and at local image digests and tags; never starts Python for this.
- `plex-2026-10`: Plex Media Server, four chained flaws exploited since 16 Oct, fixed in 1.43.3.10861 ([Plex](https://forums.plex.tv/t/important-security-update-for-plex-media-server-v1-43-2-and-earlier/942319)). Reads the version from the Debian package record or the macOS app; never runs Plex.
- `brotli-2026-10`: a buffer overflow in Brotli's decoder (CVE-2026-111497), fixed in Brotli 1.0.10, 1.1.1 and 1.2.1 on 21 Oct 2026 ([Brotli 1.2.1](https://github.com/google/brotli/releases/tag/v1.2.1)); CISA lists Google's Brotli as known to be exploited (added 27 Oct, due 10 Nov). Node.js fixed it in 22.23.4, 24.22.1 and 26.12.1, Bun in 1.4.4, the Brotli and brotlicffi packages in 1.2.1 and 1.2.1.0; Pillow and opencv-python carry their own copies, and on 10 Nov 2026 no release of either had a fixed one. Version numbers can't tell fixed from unfixed here (Node.js 26.12.1 is fixed and reports Brotli 1.2.0; Homebrew's node uses Homebrew's Brotli; Debian's fixed packages keep 1.0.9 and 1.1.0), so Wardlatch reads each decoder's own bytes and runs nothing: the fix added an error code, so a fixed decoder's error table holds `_ERROR_FORMAT_BLOCK_SWITCH`, matched exactly beside a control string every decoder has. A copy whose table can't be read is "could not be tested", never safe. It looks at `node` and `bun` on `PATH` and in the version managers' folders, the Python packages in every site-packages folder found, and the Brotli libraries those programs link and the usual library places (Homebrew, MacPorts, conda, the system's); every same-named copy a loader might take is a candidate, and the check is SAFE only if all are fixed. For the dynamic loader's lists, a library named in `/etc/ld.so.preload` (split on spaces, tabs, line feeds and `:`, with no comment taken out, as glibc's own reading of its comments can leave a later comment's words in, or parts of them: with no `#` and no NUL in the file, the words are every name glibc may load, and more; with a `#` or a NUL, every link is "could not be tested") joins every program's libraries. On a Mac it also reads macOS's own copies, in macOS's shared library cache, for the same error code: every copy carrying it is SAFE whatever the version says (Apple can ship a fix without changing the version); a copy without it is EXPOSED where Apple's notes of 9 Nov (fixed in 27.2.1, 26.7.3 and 15.8.3) say this macOS is before the fix, and REVIEW where they say it is fixed. A cache it can't read whole, or with no copy it recognises, leaves the answer to the macOS version, and the row says so. Every rule is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)'s `lib/brotli.mjs` row; what it doesn't cover (Electron apps and browsers, single-file programs, containers, phones, Windows and more) it prints, and the by-hand guide is [wardlatch.tech/brotli/](https://wardlatch.tech/brotli/).

When the next one happens, it gets added here.

---

A free tool from Deimos AI LLC. Apache-2.0.
