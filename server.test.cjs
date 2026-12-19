const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { serve, request } = require('./server.cjs');
const { governor } = require('./gateway.cjs');
const { decide, capFor } = require('./hooks/decide.cjs');
const budgetStore = require('./budget.cjs');

// Tokens stand in for verified identities. Node 9 is a banned agent; cap 20
// (Bash) is allowed, 21 (Write) is not. Version 8 is current; asking at 7
// fails as stale, like Guará.
const users = { a: { account: 'alice', node: 1 }, b: { account: 'bob', node: 2 } };
const agentNodes = { 'claude-code': 3, rogue: 9 };
const identity = {
  resolve: ({ token, agents }) => {
    const user = users[token];
    if (!user) {
      return { error: 'invalid_token' };
    }
    if (!agents.every(a => Object.hasOwn(agentNodes, a))) {
      return { error: 'unknown_agent' };
    }
    return { account: user.account, nodes: [user.node, ...agents.map(a => agentNodes[a])] };
  },
};

function setup({ heads = [8], failAuthorize = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tucano-api-'));
  fs.chmodSync(dir, 0o700);
  const budget = budgetStore.open(path.join(dir, 'b.sqlite'));
  budget.setLimit('alice', 1000);
  budget.setLimit('bob', 1000);
  let i = 0;
  const head = () => heads[Math.min(i++, heads.length - 1)];
  const authorize = (version, nodes, cap) => {
    if (failAuthorize) {
      throw new Error('Guará unavailable');
    }
    if (version !== 8) {
      throw new Error('stale_version');
    }
    const checks = nodes.map(node => ({ decision: { version, allowed: cap === 20 && node !== 9 }, path: [node], rule: 'r' }));
    return { allowed: checks.every(c => c.decision.allowed), checks };
  };
  const gov = governor({ identity, authorize, budget });
  const socket = path.join(dir, 'run', 'api.sock');
  return { dir, socket, budget, gov, head };
}

const post = (socket, route, body, token) => request(socket, 'POST', route, { body, token });

test('local API: socket permissions, decisions, holds, isolation, fail closed', async () => {
  const s = setup({ heads: [7, 8] });
  const server = await serve({ gov: s.gov, head: s.head, socketPath: s.socket });
  try {
    assert.equal(fs.statSync(s.socket).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.dirname(s.socket)).mode & 0o777, 0o700);
    await assert.rejects(serve({ gov: s.gov, head: s.head, socketPath: s.socket }), /already running/);

    // First head read is 7 (stale): the server retries once at 8.
    assert.deepEqual((await post(s.socket, '/v1/authorize', { agents: ['claude-code'], cap: 20 }, 'a')).body, { status: 'allowed' });
    assert.deepEqual((await request(s.socket, 'GET', '/v1/health')).body, { ok: true, version: 8 });
    const denied = (await post(s.socket, '/v1/authorize', { agents: ['claude-code'], cap: 21 }, 'a')).body;
    assert.deepEqual([denied.status, denied.reason, denied.node], ['denied', 'policy', 1]);
    assert.equal((await post(s.socket, '/v1/authorize', { agents: ['rogue'], cap: 20 }, 'a')).body.node, 9);
    assert.equal((await post(s.socket, '/v1/authorize', { agents: ['made-up'], cap: 20 }, 'a')).body.reason, 'unknown_agent');
    assert.equal((await post(s.socket, '/v1/authorize', { agents: [], cap: 20 })).body.reason, 'invalid_token');

    const hold = { agents: ['claude-code'], cap: 20, key: 'job-1', maxCost: 300, ttlMs: 60_000 };
    assert.deepEqual((await post(s.socket, '/v1/holds', hold, 'a')).body, { status: 'held', key: 'job-1', account: 'alice' });
    assert.deepEqual((await post(s.socket, '/v1/holds', hold, 'a')).body, { status: 'duplicate', state: 'reserved' });
    // Bob reuses the same key: separate namespace, his own hold.
    assert.equal((await post(s.socket, '/v1/holds', hold, 'b')).body.status, 'held');
    // Bob cannot settle Alice's hold; his own settle only touches his account.
    assert.equal((await post(s.socket, '/v1/holds/settle', { key: 'job-1', cost: 100 }, 'b')).body.status, 'settled');
    assert.equal((await post(s.socket, '/v1/holds/settle', { key: 'job-1', cost: 50 }, 'b')).status, 409);
    assert.equal((await post(s.socket, '/v1/holds/release', { key: 'nope' }, 'a')).status, 409);
    assert.deepEqual((await post(s.socket, '/v1/holds/settle', { key: 'job-1', cost: 120 }, 'a')).body,
      { status: 'settled', charged: 120, overrun: 0, late: false });
    assert.equal(s.budget.account('alice').spent, 120);
    assert.equal(s.budget.account('bob').spent, 100);
    assert.equal((await post(s.socket, '/v1/holds/settle', { key: 'job-1', cost: 1 }, 'zzz')).status, 401);
    assert.equal((await post(s.socket, '/v1/holds', { ...hold, key: 'big', maxCost: 5000 }, 'a')).body.reason, 'insufficient');
    assert.equal((await post(s.socket, '/v1/holds', { ...hold, key: 'x'.repeat(129) }, 'a')).status, 400);

    // Malformed requests.
    assert.equal((await post(s.socket, '/v1/authorize', { agents: [], cap: -1 }, 'a')).status, 400);
    assert.equal((await post(s.socket, '/v1/nope', {}, 'a')).status, 404);
    const raw = (headers, body) => new Promise((resolve, reject) => {
      const req = http.request({ socketPath: s.socket, method: 'POST', path: '/v1/authorize', headers }, res => resolve(res.statusCode));
      req.on('error', reject);
      req.end(body);
    });
    assert.equal(await raw({ 'content-type': 'text/plain' }, '{}'), 415);
    assert.equal(await raw({ 'content-type': 'application/json' }, '{bad'), 400);
    assert.equal(await raw({ 'content-type': 'application/json' }, JSON.stringify({ pad: 'x'.repeat(20_000) })), 413);
  } finally {
    await new Promise(resolve => server.close(resolve));
    s.budget.close();
  }
  assert.equal(fs.existsSync(s.socket), false);

  // A stale socket file from a crash is replaced; storage errors are a 503.
  fs.writeFileSync(s.socket, '');
  const broken = setup({ failAuthorize: true });
  const server2 = await serve({ gov: broken.gov, head: broken.head, socketPath: s.socket });
  try {
    const reply = await post(s.socket, '/v1/authorize', { agents: [], cap: 20 }, 'a');
    assert.deepEqual([reply.status, reply.body], [503, { error: 'unavailable' }]);
  } finally {
    await new Promise(resolve => server2.close(resolve));
    broken.budget.close();
    fs.rmSync(s.dir, { recursive: true, force: true });
    fs.rmSync(broken.dir, { recursive: true, force: true });
  }

  // Refuses a socket directory other users can read.
  const open = fs.mkdtempSync(path.join(os.tmpdir(), 'tucano-open-'));
  fs.chmodSync(open, 0o755);
  try {
    await assert.rejects(serve({ gov: s.gov, head: s.head, socketPath: path.join(open, 'api.sock') }), /mode 0700/);
  } finally {
    fs.rmSync(open, { recursive: true, force: true });
  }
});

test('hooks: tool mapping, deny reasons, fail closed, Claude Code output', async () => {
  assert.equal(capFor({ Bash: 20, 'mcp__*': 30, 'mcp__git*': 31 }, 'mcp__git_status'), 31);
  assert.equal(capFor({ Bash: 20, 'mcp__*': 30 }, 'mcp__x'), 30);
  assert.equal(capFor({ Bash: 20 }, 'Read'), undefined);

  const s = setup();
  const server = await serve({ gov: s.gov, head: s.head, socketPath: s.socket });
  const base = { agent: 'claude-code', caps: { Bash: 20, Write: 21 }, unmapped: 'deny', onError: 'deny', muira: true, socket: s.socket };
  const token = async () => 'a';
  try {
    assert.deepEqual(await decide('Bash', { config: base, token }), { deny: false });
    const write = await decide('Write', { config: base, token });
    assert.equal(write.deny, true);
    assert.match(write.reason, /capacidade 21 para o nó 1/);
    assert.match((await decide('Read', { config: base, token })).reason, /sem capacidade mapeada/);
    assert.deepEqual(await decide('Read', { config: { ...base, unmapped: 'pass' }, token }), { deny: false });
    const noLogin = async () => {
      throw Object.assign(new Error('x'), { code: 'login_required' });
    };
    assert.match((await decide('Bash', { config: base, token: noLogin })).reason, /tucano-auth login/);
    const down = { ...base, socket: path.join(s.dir, 'missing.sock') };
    assert.equal((await decide('Bash', { config: down, token })).reason, 'Tucano indisponível');
    assert.equal((await decide('Bash', { config: { ...down, onError: 'pass' }, token })).deny, false);

    // The real Claude Code hook script, local identity mode (no token).
    const users2 = { ...base, muira: false };
    const cfg = path.join(s.dir, 'hook.json');
    fs.writeFileSync(cfg, JSON.stringify(users2));
    const hook = input => new Promise(resolve => {
      const child = execFile(process.execPath, [path.join(__dirname, 'hooks/claude-code.cjs')],
        { env: { ...process.env, TUCANO_HOOK_CONFIG: cfg } }, (error, stdout, stderr) => resolve({ code: error?.code ?? 0, stdout, stderr }));
      child.stdin.end(input);
    });
    // No bearer in local mode: the fake identity rejects it, so the hook denies.
    const out = await hook(JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }));
    assert.equal(out.code, 0);
    const decision = JSON.parse(out.stdout).hookSpecificOutput;
    assert.deepEqual([decision.hookEventName, decision.permissionDecision], ['PreToolUse', 'deny']);
    assert.match(decision.permissionDecisionReason, /Tucano recusou o pedido|invalid_token/);
    assert.equal((await hook('not json')).code, 2);
  } finally {
    await new Promise(resolve => server.close(resolve));
    s.budget.close();
    fs.rmSync(s.dir, { recursive: true, force: true });
  }
});
