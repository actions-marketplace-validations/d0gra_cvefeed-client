import { readFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { basename, relative, isAbsolute } from 'node:path';

export const DEFAULT_API = 'https://cve.zerocrew.in';
export const VERSION = '0.3.0';

/** Lockfiles and manifests the service can read, best first. */
export const MANIFESTS = [
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'package.json',
  'poetry.lock', 'Pipfile.lock', 'requirements.txt',
  'go.mod', 'Cargo.lock', 'Gemfile.lock', 'composer.lock',
];

/** Where to get a key, on whichever service the client points at. */
export const keyPage = (api = DEFAULT_API) => new URL('/account/keys', api).toString();

/** A link to one saved scan in the portal. */
export const scanUrl = (api, id) => new URL(`/scans/${encodeURIComponent(id)}`, api).toString();

export class CheckError extends Error {
  constructor(message, { status, code } = {}) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** Where this run is happening, for the history's Source column. */
export const runSource = (env = process.env) => (env.GITHUB_ACTIONS === 'true' ? 'action' : 'cli');

/** The path shown in history: relative to where the run started, never absolute. */
function pathFor(file, cwd = process.cwd()) {
  const rel = isAbsolute(file) ? relative(cwd, file) : file;
  return rel && !rel.startsWith('..') ? rel.split('\\').join('/').replace(/^\.\//, '') : basename(file);
}

/**
 * "owner/name" (or "group/sub/name") from a remote address, whichever way it
 * is spelled. Credentials embedded in an https remote are dropped here and
 * never sent anywhere.
 */
export function repoFromUrl(url) {
  const v = String(url ?? '').trim();
  if (!v) return '';
  let path = '';
  const scp = /^[\w.-]+@[\w.-]+:(.+)$/.exec(v); // git@github.com:owner/name.git
  if (scp) path = scp[1];
  else {
    try {
      path = new URL(v).pathname;
    } catch {
      return '';
    }
  }
  path = path.replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '');
  return /^[\w.-]+(\/[\w.-]+){1,4}$/.test(path) && !path.split('/').some((seg) => /^\.+$/.test(seg)) ? path : '';
}

const clean = (v) => (typeof v === 'string' ? v.trim() : '');
const runGit = (args, cwd) => {
  try {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 2000 }).trim();
  } catch {
    return '';
  }
};

/**
 * Which repository, branch and commit this run is checking, and a link to the
 * run, read from the CI system's own environment. Outside CI, from the local
 * git checkout. Nothing here is required: a field that cannot be read is left
 * out, and a run outside any repository sends none of it.
 *
 * @returns {null | { provider: string, repo?: string, ref?: string, commit?: string, runUrl?: string }}
 */
export function ciContext(env = process.env, { git = runGit, cwd = process.cwd() } = {}) {
  const pick = (o) => {
    const out = {};
    for (const [k, v] of Object.entries(o)) if (clean(v)) out[k] = clean(v);
    return out.provider ? out : null;
  };

  if (env.GITHUB_ACTIONS === 'true') {
    const server = clean(env.GITHUB_SERVER_URL) || 'https://github.com';
    return pick({
      provider: 'github',
      repo: env.GITHUB_REPOSITORY,
      // On a pull request, the branch being merged rather than refs/pull/N/merge.
      ref: env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME,
      commit: env.GITHUB_SHA,
      runUrl: env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID ? `${server}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` : '',
    });
  }
  if (env.GITLAB_CI === 'true') {
    return pick({ provider: 'gitlab', repo: env.CI_PROJECT_PATH, ref: env.CI_COMMIT_REF_NAME, commit: env.CI_COMMIT_SHA, runUrl: env.CI_PIPELINE_URL || env.CI_JOB_URL });
  }
  if (env.BITBUCKET_BUILD_NUMBER) {
    const repo = clean(env.BITBUCKET_REPO_FULL_NAME);
    return pick({
      provider: 'bitbucket', repo, ref: env.BITBUCKET_BRANCH || env.BITBUCKET_TAG, commit: env.BITBUCKET_COMMIT,
      runUrl: repo ? `https://bitbucket.org/${repo}/pipelines/results/${env.BITBUCKET_BUILD_NUMBER}` : '',
    });
  }
  if (String(env.TF_BUILD).toLowerCase() === 'true') {
    const name = clean(env.BUILD_REPOSITORY_NAME);
    const project = clean(env.SYSTEM_TEAMPROJECT);
    const collection = clean(env.SYSTEM_COLLECTIONURI);
    return pick({
      provider: 'azure',
      repo: name.includes('/') ? name : project && name ? `${project}/${name}` : '',
      ref: env.BUILD_SOURCEBRANCHNAME, commit: env.BUILD_SOURCEVERSION,
      runUrl: collection && project && env.BUILD_BUILDID ? `${collection.replace(/\/?$/, '/')}${encodeURIComponent(project)}/_build/results?buildId=${env.BUILD_BUILDID}` : '',
    });
  }
  if (env.CIRCLECI === 'true') {
    return pick({
      provider: 'circleci',
      repo: env.CIRCLE_PROJECT_USERNAME && env.CIRCLE_PROJECT_REPONAME ? `${env.CIRCLE_PROJECT_USERNAME}/${env.CIRCLE_PROJECT_REPONAME}` : '',
      ref: env.CIRCLE_BRANCH || env.CIRCLE_TAG, commit: env.CIRCLE_SHA1, runUrl: env.CIRCLE_BUILD_URL,
    });
  }
  if (env.BUILDKITE === 'true') {
    return pick({ provider: 'buildkite', repo: repoFromUrl(env.BUILDKITE_REPO), ref: env.BUILDKITE_BRANCH, commit: env.BUILDKITE_COMMIT, runUrl: env.BUILDKITE_BUILD_URL });
  }
  if (env.JENKINS_URL) {
    return pick({
      provider: 'jenkins', repo: repoFromUrl(env.GIT_URL), ref: clean(env.GIT_BRANCH).replace(/^origin\//, ''),
      commit: env.GIT_COMMIT, runUrl: env.BUILD_URL,
    });
  }
  // A terminal, or a CI we do not know: the checkout itself.
  const repo = repoFromUrl(git(['config', '--get', 'remote.origin.url'], cwd));
  if (!repo) return null;
  const ref = git(['rev-parse', '--abbrev-ref', 'HEAD'], cwd);
  return pick({ provider: 'git', repo, ref: ref === 'HEAD' ? '' : ref, commit: git(['rev-parse', 'HEAD'], cwd) });
}

/**
 * The project a check is filed under in the dashboard: an explicit name if
 * one was given (--project, the Action's project input, CVEFEED_PROJECT),
 * else the repository and the lockfile's path in it - "acme/web/package-lock.json"
 * - so each lockfile of each repository is its own project, else the path.
 */
export function projectFor(file, { project, ci, cwd = process.cwd() } = {}) {
  const named = clean(project).replace(/\s+/g, ' ').slice(0, 120);
  if (named) return named;
  const path = pathFor(file, cwd);
  return (ci?.repo ? `${ci.repo}/${path}` : path).slice(0, 120);
}

/**
 * Check one manifest. Returns the service's answer untouched, so a new field
 * on the server shows up here without a client release.
 *
 * An API key is required: every check runs on an account's allowance and is
 * saved to that account's scan history.
 */
export async function checkManifest(file, opts = {}) {
  const {
    api = DEFAULT_API, apiKey, onlyExploitable = false, includeClean = false, timeoutMs = 120_000, source = runSource(),
    project = process.env.CVEFEED_PROJECT, ci = ciContext(),
  } = opts;
  if (!apiKey) {
    throw new CheckError(`An API key is required. Create one at ${keyPage(api)} and set CVEFEED_API_KEY.`, { code: 'key_required' });
  }
  const manifest = await readFile(file, 'utf8');
  const res = await fetch(new URL('/api/dependencies/check', api), {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'user-agent': `cvefeed-client/${VERSION}`,
      'x-cvefeed-source': source,
      authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      manifest, manifestType: basename(file), label: projectFor(file, { project, ci }), ...(ci ? { ci } : {}), onlyExploitable, includeClean,
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = { error: text.slice(0, 200) }; }
  if (res.status === 401) {
    throw new CheckError(
      body.code === 'key_required'
        ? `An API key is required. Create one at ${keyPage(api)} and set CVEFEED_API_KEY.`
        : `CVEFEED_API_KEY was not accepted: it is mistyped or has been revoked. Create a new one at ${keyPage(api)}.`,
      { status: 401, code: body.code ?? 'key_invalid' },
    );
  }
  if (res.status === 429) {
    const wait = res.headers.get('retry-after');
    throw new CheckError(body.error || `Rate limited${wait ? `; retry in ${wait}s` : ''}.`, { status: 429, code: body.code });
  }
  if (!res.ok) throw new CheckError(body.error || `HTTP ${res.status}`, { status: res.status, code: body.code });
  return body;
}

/** Vulnerable packages, including any that --only-exploitable hid from the list. */
export const vulnerableCount = (r) => (r.vulnerablePackages ?? 0) + (r.notExploitable?.length ?? 0);

/** Should this result fail a build? mode: 'exploit' (default), 'any' or 'none'. */
export function shouldFail(result, mode = 'exploit') {
  if (mode === 'none') return false;
  if (mode === 'any') return vulnerableCount(result) > 0;
  return (result.withKnownExploit ?? 0) > 0;
}

export function format(file, r, { api = DEFAULT_API } = {}) {
  const out = [];
  out.push(`${file}: checked ${r.checked} packages — ${r.withKnownExploit ?? 0} with known exploit code, ${vulnerableCount(r)} vulnerable`);
  for (const p of r.patchFirst ?? []) {
    out.push(`  PATCH FIRST  ${p.package} -> ${p.upgradeTo ?? 'no fix known'}${p.majorBump ? ' (major bump)' : ''}`);
    out.push(`               ${p.because}`);
  }
  const rest = (r.upgrades ?? []).filter((u) => u.worstExploit === 'none known');
  if (rest.length) {
    out.push(`  Vulnerable, no public exploit known (${rest.length}):`);
    for (const u of rest.slice(0, 10)) out.push(`    ${u.package} -> ${u.upgradeTo ?? 'no fix known'} (${u.fixes} fix${u.fixes === 1 ? '' : 'es'})`);
    if (rest.length > 10) out.push(`    …and ${rest.length - 10} more (use --json)`);
  }
  if (r.notExploitable?.length) out.push(`  Hidden by --only-exploitable: ${r.notExploitable.length} vulnerable with no known exploit`);
  if (r.osv && r.osv.ok === false) out.push(`  WARNING: the advisory source was unreachable, so this is not a clean result: ${r.osv.error ?? ''}`);
  for (const x of r.rejected ?? []) out.push(`  could not check ${JSON.stringify(x)}`);
  if (r.scanId) out.push(`  Saved to your scans: ${scanUrl(api, r.scanId)}`);
  return out.join('\n');
}

export function markdown(file, r, { api = DEFAULT_API } = {}) {
  const rows = (r.patchFirst ?? []).map((p) => `| \`${p.package}\` | ${p.upgradeTo ?? '—'} | ${p.because} |`);
  return [
    `### CVEfeed: \`${file}\``,
    `Checked ${r.checked} packages: **${r.withKnownExploit ?? 0}** with known exploit code, ${vulnerableCount(r)} vulnerable.`,
    ...(rows.length ? ['', '| Package | Upgrade to | Why first |', '|---|---|---|', ...rows] : []),
    ...(r.scanId ? ['', `[Open this scan in CVEfeed](${scanUrl(api, r.scanId)})`] : []),
    '',
  ].join('\n');
}
