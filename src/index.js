import { readFile } from 'node:fs/promises';
import { basename, relative, isAbsolute } from 'node:path';

export const DEFAULT_API = 'https://cve.zerocrew.in';
export const VERSION = '0.2.0';

/** Lockfiles and manifests the service can read, best first. */
export const MANIFESTS = [
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'package.json',
  'poetry.lock', 'Pipfile.lock', 'requirements.txt',
  'go.mod', 'Cargo.lock', 'Gemfile.lock', 'composer.lock',
];

/** Where to get a key, on whichever service the client points at. */
export const keyPage = (api = DEFAULT_API) => new URL('/mcp?show=keys', api).toString();

/** A link to one saved scan in the portal. */
export const scanUrl = (api, id) => new URL(`/dependencies#scan=${encodeURIComponent(id)}`, api).toString();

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
function labelFor(file, cwd = process.cwd()) {
  const rel = isAbsolute(file) ? relative(cwd, file) : file;
  return rel && !rel.startsWith('..') ? rel.split('\\').join('/') : basename(file);
}

/**
 * Check one manifest. Returns the service's answer untouched, so a new field
 * on the server shows up here without a client release.
 *
 * An API key is required: every check runs on an account's allowance and is
 * saved to that account's scan history.
 */
export async function checkManifest(file, opts = {}) {
  const { api = DEFAULT_API, apiKey, onlyExploitable = false, includeClean = false, timeoutMs = 120_000, source = runSource() } = opts;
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
    body: JSON.stringify({ manifest, manifestType: basename(file), label: labelFor(file), onlyExploitable, includeClean }),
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
