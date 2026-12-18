<div align="center">

```
 ██████ ██    ██ ███████     ███████ ███████ ███████ ██████
██      ██    ██ ██          ██      ██      ██      ██   ██
██      ██    ██ █████       █████   █████   █████   ██   ██
██       ██  ██  ██          ██      ██      ██      ██   ██
 ██████   ████   ███████     ██      ███████ ███████ ██████
                         client
```

### **[cve.zerocrew.in](https://cve.zerocrew.in)**

**Arm your pipelines and agents with knowledge of vulnerabilities — and the exploits that exist for them.**

[![live](https://img.shields.io/badge/live-cve.zerocrew.in-d2694f?style=flat-square)](https://cve.zerocrew.in)
[![mcp](https://img.shields.io/badge/MCP-6_tools-5a9c98?style=flat-square)](#mcp-for-agents)
[![action](https://img.shields.io/badge/GitHub-Action-6e6d6a?style=flat-square)](#github-action)
[![licence](https://img.shields.io/badge/client-MIT-5f9b7e?style=flat-square)](#licence)
[![deps](https://img.shields.io/badge/dependencies-0-9c5f12?style=flat-square)](package.json)

</div>

---

`npm audit` hands you a wall of forty advisories and no way to tell which one
matters this afternoon. This is the open client for [CVEfeed](https://cve.zerocrew.in):
point it at a lockfile and it gives you the short worklist — the packages where
someone has actually written exploit code — with the version to move to.

```bash
export CVEFEED_API_KEY=cvf_live_...   # free: https://cve.zerocrew.in/account/keys
npx github:d0gra/cvefeed-client check
```

```
package-lock.json: checked 612 packages — 2 with known exploit code, 9 vulnerable
  PATCH FIRST  lodash@4.17.15 -> 4.17.21
               CVE-2021-23337 — exploit signals: public-exploit, poc.
  PATCH FIRST  minimist@1.2.5 -> 1.2.8 (major bump)
               CVE-2021-44906 is being exploited in the wild (CISA KEV).
  Vulnerable, no public exploit known (7):
    ...
```

*(Illustrative output; the format is real, the numbers are not from a real project.)*

## What makes it different from `npm audit`

- **Ordered by what someone could actually run against you** — whether
  exploitation has been *observed in the wild*, *weaponized* into a Metasploit
  module, archived as a *public exploit*, or published as *proof-of-concept*
  code. A 7.5 with a ready-made module outranks a 9.8 nobody has written
  anything for.
- **Exact versions, not ranges** — every package is resolved at the version
  your lockfile installs, so 4.17.21 is fine where 4.17.15 is not, and npm
  `zip` and crates.io `zip` are never confused.
- **An upgrade plan, not a list** — the version that clears *every* advisory
  on a package, flagged when it means a major bump.
- **Honest about failure** — if the advisory source cannot be reached the run
  exits `2`, never a green tick. An empty result means no advisory is known
  for that exact version, not that the package is safe.
- **Every run is kept, and compared** — each check lands in
  [Scans](https://cve.zerocrew.in/scans): what is exposed across all your
  lockfiles right now, a 30-day trend, and for each run what is *new* and what
  was *fixed* since the last run of that file — with where it ran (laptop, CI)
  and the key that ran it. Findings only: never the lockfile itself.
- **Zero dependencies** — a few small files and nothing to audit in the thing
  that audits.
- **Works for agents too** — the same service speaks MCP, so Claude and other
  agents can ask the same questions. See [MCP](#mcp-for-agents).

## Quick start

You need a free API key: sign in with GitHub at
[cve.zerocrew.in/account/keys](https://cve.zerocrew.in/account/keys), give the key a
name (say `laptop` or `github-actions`), and copy it. It is shown once.

```bash
export CVEFEED_API_KEY=cvf_live_...
npx github:d0gra/cvefeed-client check                      # every lockfile in this directory
npx github:d0gra/cvefeed-client check package-lock.json    # one file
npx github:d0gra/cvefeed-client check --fail-on any        # fail on any vulnerability
```

Reads `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `package.json`,
`requirements.txt`, `poetry.lock`, `Pipfile.lock`, `go.mod`, `Cargo.lock`,
`Gemfile.lock` and `composer.lock`. A lockfile is much better than a manifest —
a manifest states ranges, which are coerced to their floor and flagged
approximate.

Needs Node 18.17 or later and no install step. Each run prints a link to the
saved scan.

### Options

| Option | Does |
| --- | --- |
| `--fail-on exploit` | exit `1` when a package has known exploit code *(default)* |
| `--fail-on any` | exit `1` on any known vulnerability |
| `--fail-on none` | report only, never fail |
| `--only-exploitable` | hide packages with no known exploit |
| `--include-clean` | also list packages with no advisories |
| `--json` | print the service's raw answer |
| `--project <name>` | the project to save under (or `CVEFEED_PROJECT`); see below |
| `--api <url>` | service address (or `CVEFEED_API`) |

### Project names

Each check is filed under a project in your dashboard, and compared with the
last check of the same project. With no `--project`, the name is the
repository and the lockfile's path in it, such as
`acme/web/package-lock.json`, so every lockfile of every repository is its own
project. The repository, branch, commit and a link to the run are read from the
CI's own variables in GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure
Pipelines, CircleCI, Jenkins and Buildkite, and from the local git checkout
anywhere else.

`CVEFEED_API_KEY` is required. A missing key, or one that was revoked, exits
`2` with a link to where to make a new one.

Exit codes: `0` ok · `1` findings at the `--fail-on` level · `2` could not check.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: d0gra/cvefeed-client@v0
  with:
    fail-on: exploit
    api-key: ${{ secrets.CVEFEED_API_KEY }}
```

Save the key as the repository secret `CVEFEED_API_KEY` (Settings → Secrets
and variables → Actions). A key named after where it runs, such as
`github-actions`, makes CI runs easy to pick out in your history.

Findings are written to the job summary, with a link to the saved scan.

| Input | Default | |
| --- | --- | --- |
| `files` | all lockfiles found | space-separated paths |
| `fail-on` | `exploit` | `exploit`, `any` or `none` |
| `api-key` | **required** | your CVEfeed API key, from a secret |
| `project` | the repository and path | project name in the dashboard |
| `api-url` | `https://cve.zerocrew.in` | |

## Library

```js
import { checkManifest, shouldFail } from 'cvefeed-client';

const result = await checkManifest('package-lock.json', { apiKey: process.env.CVEFEED_API_KEY });
console.log(result.patchFirst);
if (shouldFail(result, 'exploit')) process.exitCode = 1;
```

`checkManifest` returns the service's answer untouched, so a new field on the
server appears here without a client release.

## MCP for agents

```bash
claude mcp add --transport http cvefeed https://imphhoxdrcgmjnamstbi.supabase.co/functions/v1/mcp
```

Your client opens a browser once so you can approve it. For CI or an agent with
no browser, present a key as a bearer token with
`--header "Authorization: Bearer cvf_live_..."`.

| Tool | Does |
| --- | --- |
| `check_dependencies` | **Paste a lockfile.** Every package at its exact version, ordered by whether exploit code exists |
| `search_cves` | Filter by package or vendor, severity, CVSS, EPSS, exploitation, exploit maturity, AI-stack category or recency |
| `get_cve` | One vulnerability in full by CVE, GHSA or EUVD ID, with community PoCs |
| `get_exploits` | The exploit picture for one CVE: maturity, evidence, and links to the Metasploit module, Exploit-DB entry and Nuclei template |
| `list_exploited` | What CISA confirms is being exploited right now |
| `feed_status` | What is stored and which registers answered |

Ask it *"are any of our dependencies exploitable?"* or *"what landed overnight
that has a public exploit?"*

## What it sends

Your lockfile's contents go to the CVEfeed service so it can be checked. No
source code is read or sent, and the lockfile is not stored: your history keeps
the findings (vulnerable packages, advisories, fixes), the project name, and
where the run came from: the CI system, repository, branch, commit and a link
to the run. The name and version of every package checked is kept as well only
if you turn on the dependency inventory at
[cve.zerocrew.in/scans/inventory](https://cve.zerocrew.in/scans/inventory); it
is off unless you do, and turning it off deletes those lists. Credentials
embedded in a git remote address are dropped before anything is sent. Set
`--project` to name the project yourself.

Checks run on your account's hourly allowance, the same one the website and
the MCP server use, so a key adds a way in, not a second budget. An account
holds three active keys; revoke one at
[cve.zerocrew.in/account/keys](https://cve.zerocrew.in/account/keys) and anything
using it stops within a minute.

## This repo and the service

This repository is **only the client**: the CLI, the Action and the library. The
vulnerability data, exploit intelligence and matching run on the hosted service
at [cve.zerocrew.in](https://cve.zerocrew.in), which is separate and not covered
by this licence.

## Develop

```bash
npm test
```

Tests run against a local mock of the service; nothing leaves your machine.

## Licence

The client is [MIT](LICENSE). The CVEfeed service and its data are governed by
its own [terms](https://cve.zerocrew.in/terms).
