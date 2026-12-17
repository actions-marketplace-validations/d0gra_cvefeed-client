import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkManifest, shouldFail, format } from '../src/index.js';

let seen;
const server = createServer((req, res) => {
  let b = ''; req.on('data', (c) => (b += c));
  req.on('end', () => {
    seen = { url: req.url, auth: req.headers.authorization, body: JSON.parse(b) };
    const bad = seen.body.manifest.includes('boom');
    res.writeHead(bad ? 429 : 200, { 'content-type': 'application/json', ...(bad ? { 'retry-after': '30' } : {}) });
    res.end(JSON.stringify(bad ? {} : {
      checked: 3, vulnerablePackages: 1, withKnownExploit: 1, osv: { ok: true },
      patchFirst: [{ package: 'lodash@4.17.15', upgradeTo: '4.17.21', because: 'CVE-X is being exploited in the wild (CISA KEV).' }],
    }));
  });
});
await new Promise((r) => server.listen(0, r));
const api = `http://127.0.0.1:${server.address().port}`;
const dir = mkdtempSync(join(tmpdir(), 'cvf-'));
const lock = join(dir, 'package-lock.json'); writeFileSync(lock, '{}');

const r = await checkManifest(lock, { api, apiKey: 'tok' });
assert.equal(seen.url, '/api/dependencies/check');
assert.equal(seen.auth, 'Bearer tok');
assert.equal(seen.body.manifestType, 'package-lock.json');
assert.ok(shouldFail(r, 'exploit') && shouldFail(r, 'any') && !shouldFail(r, 'none'));
assert.match(format(lock, r), /PATCH FIRST {2}lodash@4\.17\.15 -> 4\.17\.21/);

const bad = join(mkdtempSync(join(tmpdir(), 'cvf-')), 'Cargo.lock'); writeFileSync(bad, 'boom');
await assert.rejects(checkManifest(bad, { api }), /Rate limited; retry in 30s/);

import { spawn } from 'node:child_process';
const run = (args, cwd = process.cwd()) => new Promise((resolve) => {
  const c = spawn('node', [join(process.cwd(), 'bin/cvefeed.js'), 'check', ...args, '--api', api], { cwd });
  c.on('close', resolve);
});
assert.equal(await run([lock]), 1);
assert.equal(await run([lock, '--fail-on', 'none']), 0);
assert.equal(await run([bad]), 2);
assert.equal(await run([], dir), 1); // finds package-lock.json in the working directory

server.close();
console.log('client tests passed');
