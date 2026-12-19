// Tucano local API over a Unix socket (0600, in a 0700 directory), so only
// processes of the same OS user can reach it. No TCP port: browsers cannot
// hit it (no CSRF or DNS rebinding) and other users on the machine cannot
// either. Every answer fails closed: any storage or Guará error is a 503.
//
//   GET  /v1/health                        {"ok":true,"version":N}
//   POST /v1/authorize  {agents, cap}      allowed or denied (no budget)
//   POST /v1/holds      {agents, cap, key, maxCost, ttlMs}
//   POST /v1/holds/settle  {key, cost}
//   POST /v1/holds/release {key}
//
// Identity: `Authorization: Bearer <Muira access token>` for the Muira option;
// the local option ignores it. `agents` names the delegation chain and comes
// from the launcher's configuration (see hooks/). Any process of this OS user
// can call the socket, so the agent name is a label the user controls, not a
// proof: the user (or Muira account) is what is authenticated.
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');

const MAX_BODY = 16 * 1024;

function defaultSocket() {
  const base = process.env.XDG_RUNTIME_DIR ?? path.join(require('node:os').tmpdir(), `tucano-${process.getuid()}`);
  return path.join(base, 'tucano', 'api.sock');
}

function prepareDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = fs.statSync(dir);
  if (!st.isDirectory() || st.uid !== process.getuid() || (st.mode & 0o077) !== 0) {
    throw new Error(`Socket directory must be owned by this user with mode 0700: ${dir}`);
  }
}

// A live server answers; a stale socket file from a crash does not.
function alive(socketPath) {
  return new Promise(resolve => {
    const s = net.connect(socketPath);
    s.once('connect', () => s.end(() => resolve(true)));
    s.once('error', () => resolve(false));
  });
}

async function readJson(req) {
  if (!/^application\/json\b/.test(req.headers['content-type'] ?? '')) {
    throw Object.assign(new Error('Content-Type must be application/json'), { status: 415 });
  }
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) {
      throw Object.assign(new Error('Body too large'), { status: 413 });
    }
    chunks.push(chunk);
  }
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw new Error();
    }
    return body;
  } catch {
    throw Object.assign(new Error('Invalid JSON'), { status: 400 });
  }
}

function sessionOf(req, body) {
  const auth = req.headers.authorization ?? '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : undefined;
  return { token, agents: body.agents ?? [] };
}

const isCap = v => Number.isSafeInteger(v) && v >= 0 && v <= 0xffffffff;

// `head()` returns the current policy version. If the policy changes between
// reading it and deciding, the decision fails as stale: retry once.
async function atHead(head, fn) {
  try {
    return await fn(head());
  } catch (error) {
    if (!/stale_version/.test(error.message)) {
      throw error;
    }
    return fn(head());
  }
}

function handler({ gov, head, log = () => {} }) {
  return async (req, res) => {
    const send = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    const route = `${req.method} ${req.url}`;
    try {
      if (route === 'GET /v1/health') {
        return send(200, { ok: true, version: head() });
      }
      if (req.method !== 'POST') {
        return send(404, { error: 'not_found' });
      }
      const body = await readJson(req);
      const session = sessionOf(req, body);
      let result;
      if (req.url === '/v1/authorize') {
        if (!isCap(body.cap)) {
          return send(400, { error: 'invalid_cap' });
        }
        result = await atHead(head, version => gov.check({ session, version, cap: body.cap }));
      } else if (req.url === '/v1/holds') {
        if (!isCap(body.cap)) {
          return send(400, { error: 'invalid_cap' });
        }
        const { cap, key, maxCost, ttlMs } = body;
        result = await atHead(head, version => gov.admit({ session, version, cap, key, maxCost, ttlMs }));
      } else if (req.url === '/v1/holds/settle') {
        result = await gov.settle({ session, key: body.key, cost: body.cost });
      } else if (req.url === '/v1/holds/release') {
        result = await gov.release({ session, key: body.key });
      } else {
        return send(404, { error: 'not_found' });
      }
      log({ route: req.url, status: result.status, reason: result.reason });
      return send(200, result);
    } catch (error) {
      if (error.status) {
        return send(error.status, { error: error.message });
      }
      if (error instanceof TypeError || /^Invalid |^Missing /.test(error.message)) {
        return send(400, { error: error.message });
      }
      if (['invalid_token', 'unauthenticated', 'unknown_subject', 'unknown_agent', 'machine_token', 'mfa_required'].includes(error.code)) {
        return send(401, { error: error.code });
      }
      if (/Unknown reservation|Reservation already|Key reused/.test(error.message)) {
        return send(409, { error: error.message });
      }
      log({ route: req.url, error: error.message });
      return send(503, { error: 'unavailable' }); // fail closed, details stay in the log
    }
  };
}

async function serve({ gov, head, socketPath = defaultSocket(), log }) {
  prepareDir(path.dirname(socketPath));
  if (fs.existsSync(socketPath)) {
    if (await alive(socketPath)) {
      throw new Error(`Tucano is already running on ${socketPath}`);
    }
    fs.rmSync(socketPath);
  }
  const server = http.createServer(handler({ gov, head, log }));
  server.requestTimeout = 30_000;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, resolve);
  });
  fs.chmodSync(socketPath, 0o600);
  server.on('close', () => fs.rmSync(socketPath, { force: true }));
  return server;
}

// Client used by hooks and tests.
function request(socketPath, method, route, { body, token } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = http.request({
      socketPath, method, path: route, timeout: 10_000,
      headers: {
        ...(payload ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
    }, res => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', d => (data += d));
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, body: JSON.parse(data) });
        } catch {
          reject(new Error('Invalid reply from Tucano'));
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('Tucano timed out')));
    req.on('error', reject);
    req.end(payload);
  });
}

module.exports = { serve, request, defaultSocket };
