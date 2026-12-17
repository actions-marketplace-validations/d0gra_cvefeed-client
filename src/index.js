import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';

export const DEFAULT_API = 'https://cve.zerocrew.in';

/** Lockfiles and manifests the service can read, best first. */
export const MANIFESTS = [
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'package.json',
  'poetry.lock', 'Pipfile.lock', 'requirements.txt',
  'go.mod', 'Cargo.lock', 'Gemfile.lock', 'composer.lock',
];

/**
 * Check one manifest. Returns the service's answer untouched, so a new field
 * on the server shows up here without a client release.
 */
export async function checkManifest(file, opts = {}) {
  const { api = DEFAULT_API, apiKey, onlyExploitable = false, includeClean = false, timeoutMs = 120_000 } = opts;
  const manifest = await readFile(file, 'utf8');
  const res = await fetch(new URL('/api/dependencies/check', api), {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'user-agent': 'cvefeed-client/0.1',
      ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}),
    },
    body: JSON.stringify({ manifest, manifestType: basename(file), onlyExploitable, includeClean }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = { error: text.slice(0, 200) }; }
  if (res.status === 429) {
    const wait = res.headers.get('retry-after');
    throw new Error(`Rate limited${wait ? `; retry in ${wait}s` : ''}. Set CVEFEED_API_KEY for a per-account budget.`);
  }
  if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
  return body;
}

/** Should this result fail a build? mode: 'exploit' (default), 'any' or 'none'. */
export function shouldFail(result, mode = 'exploit') {
  if (mode === 'none') return false;
  if (mode === 'any') return (result.vulnerablePackages ?? 0) > 0;
  return (result.withKnownExploit ?? 0) > 0;
}

export function format(file, r) {
  const out = [];
  out.push(`${file}: checked ${r.checked} packages — ${r.withKnownExploit ?? 0} with known exploit code, ${r.vulnerablePackages ?? 0} vulnerable`);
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
  if (r.osv && r.osv.ok === false) out.push(`  WARNING: the advisory source was unreachable, so this is not a clean result: ${r.osv.error ?? ''}`);
  for (const x of r.rejected ?? []) out.push(`  could not check ${JSON.stringify(x)}`);
  return out.join('\n');
}

export function markdown(file, r) {
  const rows = (r.patchFirst ?? []).map((p) => `| \`${p.package}\` | ${p.upgradeTo ?? '—'} | ${p.because} |`);
  return [
    `### CVEfeed: \`${file}\``,
    `Checked ${r.checked} packages: **${r.withKnownExploit ?? 0}** with known exploit code, ${r.vulnerablePackages ?? 0} vulnerable.`,
    ...(rows.length ? ['', '| Package | Upgrade to | Why first |', '|---|---|---|', ...rows] : []),
    '',
  ].join('\n');
}
