// Muira login for Tucano on a developer machine: Authorization Code + PKCE
// (S256) with a loopback redirect, then refresh with rotation. Muira clients
// are always confidential, so the client secret lives in the OS keyring next
// to the session, never in files, flags or the chat.
//
// Tokens never reach logs. Only the access token leaves this module, and only
// to be passed to identity.muira() as `session.token`.
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');
const { checkIssuer, jwtVerifier } = require('./identity.cjs');

const random = () => crypto.randomBytes(32).toString('base64url');

// Linux Secret Service through libsecret's `secret-tool`. Values go through
// stdin, so they never appear in the process list.
function keyring({ service = 'tucano', run = execFileSync } = {}) {
  service = service || 'tucano';
  return {
    get(name) {
      try {
        return run('secret-tool', ['lookup', 'service', service, 'name', name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }) || null;
      } catch {
        return null; // exit 1: not found
      }
    },
    set(name, value) {
      run('secret-tool', ['store', `--label=Tucano ${name}`, 'service', service, 'name', name], { input: value, stdio: ['pipe', 'ignore', 'inherit'] });
    },
    delete(name) {
      try {
        run('secret-tool', ['clear', 'service', service, 'name', name], { stdio: 'ignore' });
      } catch {
        // already absent
      }
    },
  };
}

// Opt-in fallback when no Secret Service is available (e.g. KWallet with its
// Secret Service API disabled). Plain JSON, mode 0600 in a 0700 directory,
// written atomically. Weaker than a keyring: any process of this user (and
// backups of the home) can read it.
function fileStore({ service = 'tucano', dir = path.join(os.homedir(), '.local/state/tucano') } = {}) {
  const file = path.join(dir, `${service}.secrets.json`);
  const read = () => {
    try {
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (error) {
      if (error.code === 'ENOENT') {
        return {};
      }
      throw error;
    }
  };
  const write = data => {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
    fs.renameSync(tmp, file);
  };
  return {
    get: name => read()[name] ?? null,
    set(name, value) {
      write({ ...read(), [name]: value });
    },
    delete(name) {
      const data = read();
      delete data[name];
      write(data);
    },
  };
}

// {store: "keyring" (default) | "file", keyringService} from muira.json.
function storeFor({ store = 'keyring', keyringService } = {}) {
  if (store === 'file') {
    return fileStore({ service: keyringService || 'tucano' });
  }
  if (store !== 'keyring') {
    throw new Error('store must be "keyring" or "file"');
  }
  return keyring({ service: keyringService });
}

function memoryStore(initial = {}) {
  const data = new Map(Object.entries(initial));
  return { get: n => data.get(n) ?? null, set: (n, v) => data.set(n, v), delete: n => data.delete(n) };
}

function openBrowser(url) {
  process.stderr.write(`Abra no navegador para entrar no Muira:\n${url}\n`);
  try {
    spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).on('error', () => {}).unref();
  } catch {
    // the printed URL is enough
  }
}

// Cross-process lock so two Tucano processes never refresh with the same
// token: Muira revokes the whole family when an old refresh token is reused.
async function withLock(file, fn, { staleMs = 30_000, waitMs = 15_000 } = {}) {
  const start = Date.now();
  for (;;) {
    try {
      fs.closeSync(fs.openSync(file, 'wx', 0o600));
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
      try {
        if (Date.now() - fs.statSync(file).mtimeMs > staleMs) {
          fs.rmSync(file, { force: true });
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() - start > waitMs) {
        throw new Error('Timed out waiting for the Tucano session lock');
      }
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  }
  try {
    return await fn();
  } finally {
    fs.rmSync(file, { force: true });
  }
}

function muiraLogin({
  issuer, clientId, redirectUri, store = keyring(), lockFile,
  scope = 'openid profile email', fetch = globalThis.fetch, now = () => Date.now(),
}) {
  checkIssuer(issuer);
  const redirect = new URL(redirectUri);
  if (redirect.protocol !== 'http:' || !['127.0.0.1', '[::1]', 'localhost'].includes(redirect.hostname) || !redirect.port) {
    throw new Error('redirectUri must be http on loopback with an explicit port');
  }
  if (!clientId) {
    throw new Error('Missing clientId');
  }
  const lock = lockFile ?? `${os.tmpdir()}/tucano-${crypto.createHash('sha256').update(issuer + clientId).digest('hex').slice(0, 16)}.lock`;
  const verifyJwt = jwtVerifier({ issuer, audience: clientId, fetch, now });
  let discovery = null;

  async function endpoints() {
    if (!discovery) {
      const response = await fetch(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
      discovery = await response.json();
      if (discovery.issuer !== issuer) {
        throw new Error('Issuer mismatch in discovery');
      }
    }
    return discovery;
  }

  function secret() {
    const value = store.get('client_secret');
    if (!value) {
      throw new Error('Missing client secret in the keyring (secret-tool store --label="Tucano client_secret" service tucano name client_secret)');
    }
    return value.trim();
  }

  async function token(params) {
    const { token_endpoint } = await endpoints();
    const body = new URLSearchParams({ ...params, client_id: clientId, client_secret: secret() });
    const response = await fetch(token_endpoint, {
      method: 'POST', body, headers: { 'content-type': 'application/x-www-form-urlencoded' },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      // RFC 6749 says `error: "invalid_grant"`; Muira answers
      // `error_code: "INVALID_GRANT"` (or REFRESH_TOKEN_REUSED). Accept both.
      const code = data.error ?? (typeof data.error_code === 'string' ? data.error_code.toLowerCase() : 'token_error');
      const error = new Error(`Muira token error: ${code} (${response.status})`);
      error.code = code;
      throw error;
    }
    return data;
  }

  function save(data, previous) {
    const session = {
      access: data.access_token,
      accessExp: now() + (Number(data.expires_in) || 3600) * 1000,
      refresh: data.refresh_token ?? previous?.refresh ?? null,
    };
    store.set('session', JSON.stringify(session));
    return session;
  }

  function load() {
    try {
      return JSON.parse(store.get('session') ?? 'null');
    } catch {
      return null;
    }
  }

  // Waits for exactly one callback carrying our state; anything else is
  // answered 400 and ignored, so a stray request cannot end the login.
  function callback(state, timeoutMs) {
    let finish;
    const result = new Promise((resolve, reject) => {
      finish = (error, params) => (error ? reject(error) : resolve(params));
    });
    const server = http.createServer((req, res) => {
      const url = new URL(req.url, redirect.origin);
      if (url.pathname !== redirect.pathname || url.searchParams.get('state') !== state) {
        res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' }).end('Pedido inesperado.');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
        .end('<!doctype html><meta charset="utf-8"><title>Tucano</title><p>Pronto. Pode fechar esta aba.</p>');
      finish(null, url.searchParams);
    });
    const timer = setTimeout(() => finish(new Error('Login timed out')), timeoutMs);
    const ready = new Promise((resolve, reject) => {
      server.once('error', error => {
        finish(error); // port busy: stop the timer too
        reject(error);
      });
      server.listen(Number(redirect.port), redirect.hostname.replace(/^\[|\]$/g, ''), resolve);
    });
    const done = result.finally(() => {
      clearTimeout(timer);
      server.close();
    });
    done.catch(() => {}); // awaited by login(); avoid an unhandled rejection if it never gets there
    return { ready, done, cancel: error => finish(error) };
  }

  return {
    // `acr: 'mfa'` and `maxAge` ask Muira for a recent second factor (ops).
    async login({ open = openBrowser, acr, maxAge, timeoutMs = 300_000 } = {}) {
      const { authorization_endpoint } = await endpoints();
      const verifier = random();
      const state = random();
      const nonce = random();
      const params = new URLSearchParams({
        response_type: 'code', client_id: clientId, redirect_uri: redirectUri, scope, state, nonce,
        code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256',
      });
      if (acr) {
        params.set('acr_values', acr);
      }
      if (maxAge !== undefined) {
        params.set('max_age', String(maxAge));
      }
      const wait = callback(state, timeoutMs);
      await wait.ready;
      try {
        await open(`${authorization_endpoint}?${params}`);
      } catch (error) {
        wait.cancel(error);
      }
      const result = await wait.done;
      if (result.get('error')) {
        throw new Error(`Muira login error: ${result.get('error')}`);
      }
      const code = result.get('code');
      if (!code) {
        throw new Error('Muira login returned no code');
      }
      const data = await token({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier });
      // The id_token binds this response to our request (nonce) and client.
      const id = await verifyJwt(data.id_token);
      if (id.error || id.claims.nonce !== nonce || id.claims.token_use !== undefined) {
        throw new Error('Invalid id_token from Muira');
      }
      return withLock(lock, async () => {
        save(data);
        return { sub: id.claims.sub, amr: id.claims.amr ?? [] };
      });
    },

    // Returns a valid access token, refreshing (and rotating) under the lock.
    async accessToken({ skewMs = 120_000 } = {}) {
      const fresh = s => s?.access && s.accessExp - skewMs > now();
      const current = load();
      if (fresh(current)) {
        return current.access;
      }
      return withLock(lock, async () => {
        const session = load(); // another process may have rotated already
        if (fresh(session)) {
          return session.access;
        }
        if (!session?.refresh) {
          throw Object.assign(new Error('Login required: run the Tucano login'), { code: 'login_required' });
        }
        try {
          return save(await token({ grant_type: 'refresh_token', refresh_token: session.refresh }), session).access;
        } catch (error) {
          if (error.code === 'invalid_grant' || error.code === 'refresh_token_reused') {
            store.delete('session');
            throw Object.assign(new Error('Session revoked or expired: run the Tucano login'), { code: 'login_required' });
          }
          throw error; // Muira unavailable: keep the session and retry later
        }
      });
    },

    async logout() {
      await withLock(lock, async () => {
        const session = load();
        store.delete('session');
        const { revocation_endpoint } = await endpoints();
        if (session?.refresh && revocation_endpoint) {
          await fetch(revocation_endpoint, {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ token: session.refresh, token_type_hint: 'refresh_token', client_id: clientId, client_secret: secret() }),
          });
        }
      });
    },
  };
}

module.exports = { muiraLogin, keyring, fileStore, storeFor, memoryStore, withLock };
