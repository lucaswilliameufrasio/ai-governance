// Prepares a harness test with Muira identity against the disposable Muira
// from experiments/muira-local.sh: first admin, client, consent, PKCE login
// stored in the OS keyring under a separate service, and a muira.json.
//
//   node experiments/muira-harness-setup.cjs <out-dir> <service> [keyring|file]
//   -> writes <out-dir>/muira.json, prints {"sub": ...}
//
// Clean up afterwards: secret-tool clear service <service> name session (and
// name client_secret), or delete ~/.local/state/tucano/<service>.secrets.json. Env: MUIRA_ISSUER, MUIRA_SETUP_CODE.
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { muiraLogin, storeFor } = require('../login.cjs');

const issuer = process.env.MUIRA_ISSUER;
const code = process.env.MUIRA_SETUP_CODE;
const [outDir, service, kind = 'keyring'] = process.argv.slice(2);
if (!issuer || !code || !outDir || !service || service === 'tucano') {
  throw new Error('usage: MUIRA_ISSUER=... MUIRA_SETUP_CODE=... node muira-harness-setup.cjs <out-dir> <service other than tucano>');
}

async function api(method, url, cookie, body) {
  const response = await fetch(`${issuer}${url}`, {
    method, headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(`${method} ${url}: ${response.status} ${data.error_code ?? ''}`);
  }
  return { data: data.data ?? data, cookie: response.headers.getSetCookie().map(c => c.split(';')[0]).join('; ') };
}

async function freePort() {
  const s = net.createServer();
  await new Promise(resolve => s.listen(0, '127.0.0.1', resolve));
  const { port } = s.address();
  await new Promise(resolve => s.close(resolve));
  return port;
}

async function main() {
  const email = `tucano-harness-${crypto.randomBytes(4).toString('hex')}@example.test`;
  const { cookie } = await api('POST', '/v1/setup/complete', null, { email, password: crypto.randomBytes(18).toString('base64url'), code });
  const tenant = (await api('GET', '/v1/auth/me', cookie)).data.tenants[0].id;
  const redirectUri = `http://127.0.0.1:${await freePort()}/callback`;
  const client = (await api('POST', `/v1/clients?tenant_id=${tenant}`, cookie, { name: 'Tucano (harness)', redirect_uris: [redirectUri], scopes: ['openid'] })).data;
  await api('POST', '/v1/me/consents', cookie, { client_id: client.client_id });

  const store = storeFor({ store: kind, keyringService: service });
  store.set('client_secret', client.client_secret);
  const session = muiraLogin({ issuer, clientId: client.client_id, redirectUri, store, scope: 'openid' });
  // Plays the browser: the account chooser re-sends the request with prompt=none.
  const who = await session.login({
    open: async url => {
      const silent = new URL(url);
      silent.searchParams.set('prompt', 'none');
      const response = await fetch(silent, { redirect: 'manual', headers: { cookie } });
      const location = response.headers.get('location') ?? '';
      if (!location.startsWith(redirectUri)) {
        throw new Error(`authorize answered ${response.status}`);
      }
      await fetch(location);
    },
  });
  fs.writeFileSync(path.join(outDir, 'muira.json'), JSON.stringify({ issuer, clientId: client.client_id, redirectUri, keyringService: service, store: kind }));
  console.log(JSON.stringify({ sub: who.sub, clientId: client.client_id }));
}

main().catch(error => {
  console.error(error.message);
  process.exit(1);
});
