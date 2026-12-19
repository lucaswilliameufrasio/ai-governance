const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { muiraLogin, memoryStore } = require('./login.cjs');

const CLIENT = 'tucano-cli';
const SECRET = 'not-a-real-secret';

// Minimal Muira: discovery, JWKS, token endpoint with PKCE and refresh
// rotation (reusing a rotated token revokes the family, like Muira).
async function fakeMuira(now) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig', alg: 'RS256' };
  const codes = new Map();
  const refresh = new Map(); // token -> {family, used}
  const revoked = new Set();
  const stats = { refreshes: 0, failNext: 0 };
  let server;
  const issuer = () => `http://127.0.0.1:${server.address().port}`;
  const sign = claims => {
    const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' })).toString('base64url');
    const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
    return `${h}.${p}.${crypto.sign('RSA-SHA256', Buffer.from(`${h}.${p}`), privateKey).toString('base64url')}`;
  };
  const issue = (family, nonce, extra = {}) => {
    const t = Math.floor(now() / 1000);
    const base = { iss: issuer(), aud: CLIENT, sub: 'user-uuid-1', iat: t, exp: t + 3600, jti: crypto.randomUUID() };
    const next = crypto.randomBytes(16).toString('hex');
    refresh.set(next, { family, used: false });
    return {
      access_token: sign({ ...base, token_use: 'access' }),
      id_token: sign({ ...base, nonce, ...extra }),
      refresh_token: next, expires_in: 3600, token_type: 'Bearer',
    };
  };
  server = http.createServer(async (req, res) => {
    const send = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (req.url === '/.well-known/openid-configuration') {
      return send(200, { issuer: issuer(), jwks_uri: `${issuer()}/jwks`, authorization_endpoint: `${issuer()}/oauth/authorize`,
        token_endpoint: `${issuer()}/oauth/token`, revocation_endpoint: `${issuer()}/oauth/revoke` });
    }
    if (req.url === '/jwks') {
      return send(200, { keys: [{ kty: 'AKP', alg: 'ML-DSA-44', kid: 'pq', pub: 'AAAA' }, jwk] });
    }
    let raw = '';
    for await (const chunk of req) {
      raw += chunk;
    }
    const form = new URLSearchParams(raw);
    if (form.get('client_id') !== CLIENT || form.get('client_secret') !== SECRET) {
      return send(401, { error: 'invalid_client' });
    }
    if (req.url === '/oauth/revoke') {
      const r = refresh.get(form.get('token'));
      if (r) {
        revoked.add(r.family);
      }
      return send(200, {});
    }
    if (form.get('grant_type') === 'authorization_code') {
      const c = codes.get(form.get('code'));
      codes.delete(form.get('code'));
      const challenge = crypto.createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url');
      if (!c || c.challenge !== challenge || c.redirect !== form.get('redirect_uri')) {
        return send(400, { error: 'invalid_grant' });
      }
      return send(200, issue(crypto.randomUUID(), c.nonce, c.extra));
    }
    if (form.get('grant_type') === 'refresh_token') {
      stats.refreshes++;
      if (stats.failNext > 0) {
        stats.failNext--;
        return send(503, { error: 'temporarily_unavailable' });
      }
      const r = refresh.get(form.get('refresh_token'));
      if (!r || revoked.has(r.family)) {
        return send(401, { message: 'invalid', error_code: 'INVALID_GRANT' }); // Muira's shape
      }
      if (r.used) {
        revoked.add(r.family);
        return send(401, { message: 'reused', error_code: 'REFRESH_TOKEN_REUSED' }); // Muira's shape
      }
      r.used = true;
      return send(200, issue(r.family));
    }
    return send(400, { error: 'unsupported_grant_type' });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  // Plays the browser plus Muira's authorize step: mints a code, then hits
  // the loopback redirect. `tamper` lets a test alter the id_token or state.
  const browser = (tamper = {}) => async url => {
    const q = new URL(url).searchParams;
    assert.equal(q.get('code_challenge_method'), 'S256');
    assert.equal(q.get('client_id'), CLIENT);
    const code = crypto.randomBytes(8).toString('hex');
    codes.set(code, { challenge: q.get('code_challenge'), redirect: q.get('redirect_uri'), nonce: tamper.nonce ?? q.get('nonce'), extra: tamper.extra });
    const back = new URL(q.get('redirect_uri'));
    if (tamper.strayFirst) {
      assert.equal((await fetch(`${back}?code=evil&state=wrong`)).status, 400);
    }
    back.searchParams.set('code', code);
    back.searchParams.set('state', q.get('state'));
    assert.equal((await fetch(back)).status, 200);
  };
  return { server, issuer: issuer(), browser, stats, refresh };
}

async function freePort() {
  const s = http.createServer();
  await new Promise(resolve => s.listen(0, '127.0.0.1', resolve));
  const { port } = s.address();
  await new Promise(resolve => s.close(resolve));
  return port;
}

test('login with PKCE, refresh rotation under a cross-process lock, revocation', async () => {
  let clock = Date.now();
  const fake = await fakeMuira(() => clock);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tucano-login-'));
  try {
    const store = memoryStore({ client_secret: `${SECRET}\n` });
    const options = {
      issuer: fake.issuer, clientId: CLIENT, store, now: () => clock,
      redirectUri: `http://127.0.0.1:${await freePort()}/callback`, lockFile: path.join(dir, 'lock'),
    };
    const a = muiraLogin(options);

    await assert.rejects(a.accessToken(), e => e.code === 'login_required');
    await assert.rejects(a.login({ open: fake.browser({ nonce: 'other' }) }), /Invalid id_token/);
    await assert.rejects(a.login({ open: fake.browser({ extra: { token_use: 'access' } }) }), /Invalid id_token/);
    assert.deepEqual(await a.login({ open: fake.browser({ strayFirst: true }) }), { sub: 'user-uuid-1', amr: [] });
    const first = await a.accessToken();
    assert.equal(JSON.parse(Buffer.from(first.split('.')[1], 'base64url')).token_use, 'access');
    assert.equal(fake.stats.refreshes, 0);

    // Near expiry, two "processes" share the keyring and the lock: one refresh.
    clock += 3600_000 - 60_000;
    const b = muiraLogin(options);
    const [x, y] = await Promise.all([a.accessToken(), b.accessToken()]);
    assert.equal(x, y);
    assert.notEqual(x, first);
    assert.equal(fake.stats.refreshes, 1);

    // Muira down: the session survives and the next call refreshes.
    clock += 3600_000;
    fake.stats.failNext = 1;
    await assert.rejects(a.accessToken(), /temporarily_unavailable/);
    assert.ok(JSON.parse(store.get('session')).refresh);
    await a.accessToken();

    // A rotated-away refresh token replayed by an attacker kills the family:
    // the next refresh gets invalid_grant and the local session is dropped.
    const stolen = [...fake.refresh.entries()].find(([, r]) => r.used)[0];
    await fetch(`${fake.issuer}/oauth/token`, { method: 'POST', body: new URLSearchParams({
      grant_type: 'refresh_token', refresh_token: stolen, client_id: CLIENT, client_secret: SECRET }) });
    clock += 3600_000;
    await assert.rejects(a.accessToken(), e => e.code === 'login_required');
    assert.equal(store.get('session'), null);

    // Logout revokes server-side and clears the keyring.
    await a.login({ open: fake.browser() });
    const live = JSON.parse(store.get('session')).refresh;
    await a.logout();
    assert.equal(store.get('session'), null);
    const replay = await fetch(`${fake.issuer}/oauth/token`, { method: 'POST', body: new URLSearchParams({
      grant_type: 'refresh_token', refresh_token: live, client_id: CLIENT, client_secret: SECRET }) });
    assert.equal(replay.status, 401);

    assert.throws(() => muiraLogin({ ...options, redirectUri: 'http://example.com:80/cb' }), /loopback/);
    store.delete('client_secret');
    await assert.rejects(a.login({ open: fake.browser() }), /Missing client secret/);
    assert.equal(fs.existsSync(options.lockFile), false);
  } finally {
    fake.server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('file store: 0600 file in a 0700 dir, atomic set/get/delete', () => {
  const { fileStore, storeFor } = require('./login.cjs');
  const dir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'tucano-fs-')), 'state');
  try {
    const store = fileStore({ service: 'probe', dir });
    assert.equal(store.get('session'), null);
    store.set('client_secret', 's1');
    store.set('session', '{"a":1}');
    assert.equal(store.get('client_secret'), 's1');
    assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
    assert.equal(fs.statSync(path.join(dir, 'probe.secrets.json')).mode & 0o777, 0o600);
    store.delete('session');
    assert.equal(store.get('session'), null);
    assert.equal(fileStore({ service: 'probe', dir }).get('client_secret'), 's1');
    assert.deepEqual(fs.readdirSync(dir), ['probe.secrets.json']);
    assert.throws(() => storeFor({ store: 'plaintext' }), /keyring.*file/);
  } finally {
    fs.rmSync(path.dirname(dir), { recursive: true, force: true });
  }
});
