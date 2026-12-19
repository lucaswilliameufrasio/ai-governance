const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { localUser, muira } = require('./identity.cjs');

const agents = { 'claude-code': 30, 'sub-reviewer': 31 };
const bindings = { 'user-uuid-1': { account: 'lucas', node: 3 } };

function rsa(kid) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { kid, privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' } };
}

function sign(key, claims, header = {}) {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: key.kid, typ: 'JWT', ...header })).toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const s = crypto.sign('RSA-SHA256', Buffer.from(`${h}.${p}`), key.privateKey).toString('base64url');
  return `${h}.${p}.${s}`;
}

async function fakeMuira(keys) {
  let jwksHits = 0;
  const server = http.createServer((req, res) => {
    const base = `http://127.0.0.1:${server.address().port}`;
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration') {
      res.end(JSON.stringify({ issuer: base, jwks_uri: `${base}/oauth/jwks.json` }));
    } else if (req.url === '/oauth/jwks.json') {
      jwksHits++;
      // Post-quantum key first, as Muira publishes it; it must be ignored.
      res.end(JSON.stringify({ keys: [{ kty: 'AKP', alg: 'ML-DSA-44', kid: 'pq', pub: 'AAAA' }, ...keys.map(k => k.jwk)] }));
    } else {
      res.statusCode = 404;
      res.end('{}');
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return { server, issuer: `http://127.0.0.1:${server.address().port}`, hits: () => jwksHits };
}

test('local user resolver binds the OS account and agent chain', () => {
  const id = localUser({ bindings: { lucas: { account: 'lucas', node: 3 } }, agents, user: () => 'lucas' });
  assert.deepEqual(id.resolve({ agents: ['claude-code', 'sub-reviewer'] }), { account: 'lucas', nodes: [3, 30, 31] });
  assert.deepEqual(id.resolve({ agents: ['made-up'] }), { error: 'unknown_agent' });
  assert.deepEqual(id.resolve({ agents: ['__proto__'] }), { error: 'unknown_agent' });
  const other = localUser({ bindings: {}, agents, user: () => 'guest' });
  assert.deepEqual(other.resolve({}), { error: 'unknown_subject' });
});

test('muira resolver verifies tokens against a mixed RSA + AKP JWKS', async () => {
  const k1 = rsa('k1');
  const keys = [k1];
  const fake = await fakeMuira(keys);
  let clock = 1_800_000_000_000;
  try {
    const id = muira({ issuer: fake.issuer, audience: 'tucano-dev', bindings, agents, now: () => clock });
    const t = Math.floor(clock / 1000);
    const claims = { iss: fake.issuer, aud: 'tucano-dev', sub: 'user-uuid-1', exp: t + 3600, iat: t, token_use: 'access' };
    const ok = sign(k1, claims);
    assert.deepEqual(await id.resolve({ token: ok, agents: ['claude-code'] }), { account: 'lucas', nodes: [3, 30] });

    const bad = async (token, reason = 'invalid_token') =>
      assert.deepEqual(await id.resolve({ token, agents: [] }), { error: reason });
    await bad(sign(k1, { ...claims, aud: 'other-app' }));
    await bad(sign(k1, { ...claims, iss: 'https://evil.example' }));
    await bad(sign(k1, { ...claims, exp: t - 120 }));
    await bad(sign(k1, claims, { alg: 'HS256' }));
    await bad(sign(k1, claims, { alg: 'none' }));
    await bad(ok.slice(0, -4) + 'AAAA');
    await bad('not.a.jwt');
    await bad(sign(k1, { ...claims, token_use: 'machine' }), 'machine_token');
    const { token_use: _drop, ...idToken } = claims; // id_token: no token_use
    await bad(sign(k1, idToken));
    await bad(sign(k1, { ...claims, sub: 'stranger' }), 'unknown_subject');

    // Key rotation: unknown kid triggers a re-fetch, rate limited to once a minute.
    const k2 = rsa('k2');
    keys.push(k2);
    const before = fake.hits();
    await bad(sign(k2, claims)); // within a minute of the last fetch: no re-fetch yet
    assert.equal(fake.hits(), before);
    clock += 61_000;
    const t2 = Math.floor(clock / 1000);
    const rotated = sign(k2, { ...claims, exp: t2 + 3600 });
    assert.deepEqual(await id.resolve({ token: rotated }), { account: 'lucas', nodes: [3] });
    assert.equal(fake.hits(), before + 1);

    // ops profile: second factor required, recent.
    const ops = muira({ issuer: fake.issuer, audience: 'tucano-dev', bindings, agents,
      requireMfa: true, maxAgeSeconds: 43200, now: () => clock });
    const fresh = { ...claims, exp: t2 + 3600, amr: ['pwd', 'mfa'], auth_time: t2 - 60 };
    assert.deepEqual(await ops.resolve({ token: sign(k2, fresh) }), { account: 'lucas', nodes: [3] });
    assert.deepEqual(await ops.resolve({ token: sign(k2, { ...fresh, amr: ['pwd'] }) }), { error: 'mfa_required' });
    assert.deepEqual(await ops.resolve({ token: sign(k2, { ...fresh, auth_time: t2 - 50000 }) }), { error: 'mfa_required' });
    assert.throws(() => muira({ issuer: 'http://auth.example.com', audience: 'x', bindings }), /https/);
  } finally {
    fake.server.close();
  }
});
