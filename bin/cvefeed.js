#!/usr/bin/env node
import { existsSync, appendFileSync } from 'node:fs';
import { DEFAULT_API, MANIFESTS, checkManifest, ciContext, keyPage, shouldFail, format, markdown } from '../src/index.js';

const HELP = `cvefeed — check dependencies, exploitable ones first

Usage: cvefeed check [file...] [options]

  With no files, checks every lockfile found in the current directory.
  Every check is saved to your scan history at ${DEFAULT_API}/dependencies.

Options:
  --fail-on <exploit|any|none>  exit 1 when... (default: exploit = known exploit code)
  --only-exploitable            hide packages with no known exploit
  --include-clean               list packages with no advisories
  --json                        print the raw answer
  --project <name>              the project to save under (default: the repository
                                and the lockfile's path, e.g. acme/web/package-lock.json)
  --api <url>                   service address (default ${DEFAULT_API})
  -h, --help

Environment:
  CVEFEED_API_KEY  required. Create one at ${keyPage(DEFAULT_API)}
  CVEFEED_API      service address, as --api
  CVEFEED_PROJECT  project name, as --project

  In GitHub Actions, GitLab CI, Bitbucket, Azure Pipelines, CircleCI, Jenkins
  and Buildkite the repository, branch, commit and a link to the run are read
  from the CI's own variables; elsewhere from the local git checkout.

Exit codes: 0 ok, 1 findings at the --fail-on level, 2 could not check.`;

const args = process.argv.slice(2);
if (!args.length || args.includes('-h') || args.includes('--help')) { console.log(HELP); process.exit(args.length ? 0 : 2); }
if (args.shift() !== 'check') { console.error(HELP); process.exit(2); }

const opts = { api: process.env.CVEFEED_API || DEFAULT_API, apiKey: (process.env.CVEFEED_API_KEY || '').trim() };
let failOn = 'exploit', json = false;
const files = [];
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--fail-on') failOn = args[++i];
  else if (a === '--api') opts.api = args[++i];
  else if (a === '--project') opts.project = args[++i];
  else if (a === '--json') json = true;
  else if (a === '--only-exploitable') opts.onlyExploitable = true;
  else if (a === '--include-clean') opts.includeClean = true;
  else if (a.startsWith('-')) { console.error(`Unknown option ${a}`); process.exit(2); }
  else files.push(a);
}
if (!['exploit', 'any', 'none'].includes(failOn)) { console.error('--fail-on must be exploit, any or none'); process.exit(2); }

// Checked before reading anything, so a missing key is the first and only error.
if (!opts.apiKey) {
  console.error(`CVEFEED_API_KEY is not set. Create a key at ${keyPage(opts.api)}, then:\n\n  export CVEFEED_API_KEY=cvf_live_...\n`);
  if (process.env.GITHUB_ACTIONS === 'true') {
    console.error('In GitHub Actions, save it as the repository secret CVEFEED_API_KEY and pass it as the action\'s api-key input.');
  }
  process.exit(2);
}

const targets = files.length ? files : MANIFESTS.filter((f) => existsSync(f));
if (!targets.length) { console.error('No lockfile found. Pass a file, e.g. cvefeed check package-lock.json'); process.exit(2); }

// Read once: every file in this run comes from the same checkout and build.
opts.ci = ciContext();
const named = (opts.project ?? process.env.CVEFEED_PROJECT ?? '').trim();

let code = 0;
const results = {};
for (const file of targets) {
  try {
    // One name for several lockfiles would file an npm check and a pip check
    // as runs of one project; each keeps its path under the name instead.
    const project = named && targets.length > 1 ? `${named}/${file.replace(/^\.\//, '')}` : named;
    const r = await checkManifest(file, { ...opts, project: project || undefined });
    results[file] = r;
    if (!json) console.log(format(file, r, opts));
    if (r.osv && r.osv.ok === false) code = Math.max(code, 2);
    else if (shouldFail(r, failOn)) code = Math.max(code, 1);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown(file, r, opts));
  } catch (e) {
    console.error(`${file}: ${e.message}`);
    code = 2;
    // A bad key fails every file the same way; say it once.
    if (e.status === 401) break;
  }
}
if (json) console.log(JSON.stringify(results, null, 2));
process.exit(code);
