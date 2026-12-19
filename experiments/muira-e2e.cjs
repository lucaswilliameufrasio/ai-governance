// End to end against a real, disposable Muira (see experiments/muira-local.sh):
// first admin setup, client registration, PKCE login through the loopback
// redirect, access token -> identity.muira -> Guará -> budget, refresh
// rotation, and family revocation on refresh-token reuse.
//
// Never point this at a Muira you care about: it creates the first super admin.
// Inputs (env): MUIRA_ISSUER, MUIRA_SETUP_CODE, GUARA_BIN.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { muiraLogin, memoryStore } = require('../login.cjs');
const { muira } = require('../identity.cjs');
const { gateway } = require('../gateway.cjs');
const { authorizer } = require('../guara.cjs');
const budgetStore = require('../budget.cjs');

const issuer = process.env.MUIRA_ISSUER;
const setupCode = process.env.MUIRA_SETUP_CODE;
const guaraBin = process.env.GUARA_BIN;
if (!issuer || !setupCode || !guaraBin) {
  throw new Error('Set MUIRA_ISSUER, MUIRA_SETUP_CODE and GUARA_BIN');
}
const guaraSdk = require(path.join(path.dirname(guaraBin), '../../sdk/guara.cjs'));

function cookieOf(response) {
  return response.headers.getSetCookie().map(c => c.split(';')[0]).join('; ');
}

async function api(method, url, cookie, body) {
  const response = await fetch(`${issuer}${url}`, {
    method, headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(`${method} ${url}: ${response.status} ${data.error?.code ?? JSON.stringify(data)}`);
  }
  return { data: data.data ?? data, cookie: cookieOf(response) };
}

async function freePort() {
  const s = require('node:net').createServer();
  await new Promise(resolve => s.listen(0, '127.0.0.1', resolve));
  const { port } = s.address();
  await new Promise(resolve => s.close(resolve));
  return port;
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tucano-muira-e2e-'));
  const budget = budgetStore.open(path.join(dir, 'budget.sqlite'));
  try {
    // 1. First super admin (throwaway credentials) and a session cookie.
    const email = `tucano-e2e-${crypto.randomBytes(4).toString('hex')}@example.test`;
    const setup = await api('POST', '/v1/setup/complete', null, { email, password: crypto.randomBytes(18).toString('base64url'), code: setupCode });
    const cookie = setup.cookie;
    assert.ok(cookie, 'setup returned no session cookie');

    // 2. Register the Tucano client; the secret only exists in this process.
    const redirectUri = `http://127.0.0.1:${await freePort()}/callback`;
    const tenant = (await api('GET', '/v1/auth/me', cookie)).data.tenants[0].id;
    const client = (await api('POST', `/v1/clients?tenant_id=${tenant}`, cookie, { name: 'Tucano (e2e)', redirect_uris: [redirectUri], scopes: ['openid', 'profile', 'email'] })).data;
    assert.match(client.client_id, /\S/);
    const store = memoryStore({ client_secret: client.client_secret });

    // 3. The browser: the person clicks "Permitir" (consent) and "Continuar"
    //    (the account chooser sends the same request with prompt=none).
    await api('POST', '/v1/me/consents', cookie, { client_id: client.client_id });
    const browser = async url => {
      const silent = new URL(url);
      silent.searchParams.set('prompt', 'none');
      const response = await fetch(silent, { redirect: 'manual', headers: { cookie } });
      const location = response.headers.get('location');
      assert.equal(response.status >= 300 && response.status < 400, true, `authorize answered ${response.status}`);
      assert.ok(location.startsWith(redirectUri), `authorize redirected elsewhere: ${new URL(location).origin}`);
      assert.equal((await fetch(location)).status, 200);
    };
    const session = muiraLogin({ issuer, clientId: client.client_id, redirectUri, store, lockFile: path.join(dir, 'lock') });
    const who = await session.login({ open: browser });
    const access = await session.accessToken();

    // 4. Governed call with the real access token and the real Guará binary.
    const db = path.join(dir, 'policy.sqlite');
    guaraSdk.client(guaraBin, db, 'writer')([{ op: 'publish', version: 1, nodes: [
      { id: 1, parents: [], grants: [10], bans: [] },
      { id: 3, parents: [1], grants: [], bans: [] },
    ] }]);
    budget.setLimit('lab', 1000);
    const identity = muira({ issuer, audience: client.client_id, bindings: { [who.sub]: { account: 'lab', node: 1 } }, agents: { 'lab-agent': 3 } });
    const run = gateway({ identity, authorize: authorizer(guaraSdk, guaraBin, db), budget });
    let executed = 0;
    const call = async () => ({ value: (executed++, 'ok'), cost: 100 });
    const ask = (token, key) => run({ session: { token, agents: ['lab-agent'] }, version: 1, cap: 10, key, maxCost: 200, ttlMs: 60_000, call });
    assert.deepEqual(await ask(access, 'k1'), { status: 'ok', value: 'ok', charged: 100, overrun: 0 });
    assert.equal((await ask(access.slice(0, -3) + 'AAA', 'k2')).reason, 'invalid_token');

    // The id_token is not a bearer credential, even though it is validly signed.
    let idToken = null;
    const capture = async (url, init) => {
      const response = await fetch(url, init);
      if (String(url).endsWith('/oauth/token')) {
        idToken = (await response.clone().json()).id_token;
      }
      return response;
    };
    const login2 = muiraLogin({ issuer, clientId: client.client_id, redirectUri, fetch: capture,
      store: memoryStore({ client_secret: client.client_secret }), lockFile: path.join(dir, 'lock2') });
    await login2.login({ open: browser });
    assert.equal((await ask(idToken, 'k3')).reason, 'invalid_token');

    // 5. Refresh rotation, then reuse of the old refresh token revokes the family.
    const before = JSON.parse(store.get('session')).refresh;
    const rotated = await session.accessToken({ skewMs: 2 * 3600_000 });
    assert.notEqual(rotated, access);
    assert.notEqual(JSON.parse(store.get('session')).refresh, before);
    assert.equal((await ask(rotated, 'k4')).status, 'ok');
    const reuse = await fetch(`${issuer}/oauth/token`, { method: 'POST', body: new URLSearchParams({
      grant_type: 'refresh_token', refresh_token: before, client_id: client.client_id, client_secret: client.client_secret }) });
    // Muira answers 401 with error_code instead of RFC 6749's 400 + error.
    assert.equal((await reuse.json()).error_code, 'REFRESH_TOKEN_REUSED');
    await assert.rejects(session.accessToken({ skewMs: 2 * 3600_000 }), e => e.code === 'login_required');
    assert.equal(executed, 2);
    console.log(`Muira ${issuer}: setup, client, PKCE login, governed call via Guará, id_token refused as bearer, refresh rotated, reuse revoked the family`);
  } finally {
    budget.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
