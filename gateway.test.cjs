const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { gateway } = require('./gateway.cjs');
const budgetStore = require('./budget.cjs');

// Fake authorizer: node 3 may use cap 10; node 9 is a blocked agent.
function authorize(version, nodes, cap) {
  const checks = nodes.map(node => {
    const allowed = version === 7 && cap === 10 && node !== 9;
    return { decision: { version, allowed }, rule: allowed ? 'grant' : 'ban', path: [node] };
  });
  return { allowed: checks.every(c => c.decision.allowed), checks };
}

const sessions = {
  dev: { account: 'dev', nodes: [3] },
  delegated: { account: 'dev', nodes: [3, 9] },
};
const identity = { resolve: session => sessions[session] };

test('governed call: deny, reserve, settle, release, duplicate', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tucano-gw-'));
  const budget = budgetStore.open(path.join(dir, 'b.sqlite'));
  try {
    budget.setLimit('dev', 1000);
    const run = gateway({ identity, authorize, budget });
    let calls = 0;
    const call = async () => {
      calls++;
      return { value: 'logs', cost: 120 };
    };
    const base = { version: 7, cap: 10, maxCost: 400, ttlMs: 60000, call };

    assert.deepEqual(await run({ ...base, session: 'ghost', key: 'k0' }), { status: 'denied', reason: 'unauthenticated' });
    const blocked = await run({ ...base, session: 'delegated', key: 'k1' });
    assert.equal(blocked.reason, 'policy');
    assert.equal(blocked.node, 9);
    assert.equal((await run({ ...base, session: 'dev', cap: 11, key: 'k2' })).reason, 'policy');
    assert.equal(calls, 0);

    assert.deepEqual(await run({ ...base, session: 'dev', key: 'k3' }),
      { status: 'ok', value: 'logs', charged: 120, overrun: 0 });
    assert.deepEqual(await run({ ...base, session: 'dev', key: 'k3' }), { status: 'duplicate', state: 'settled' });
    assert.equal(calls, 1);

    await assert.rejects(run({ ...base, session: 'dev', key: 'k4', call: async () => { throw new Error('boom'); } }), /boom/);
    assert.deepEqual(budget.account('dev'), { id: 'dev', limit_micro: 1000, spent: 120, reserved: 0 });

    const unknown = await run({ ...base, session: 'dev', key: 'k5', call: async () => ({ value: 'x' }) });
    assert.equal(unknown.charged, 400);
    assert.equal(unknown.estimated, true);
    // 1000 - 120 - 400 = 480 left: a 500 hold is refused before running.
    const broke = await run({ ...base, session: 'dev', key: 'k6', maxCost: 500 });
    assert.deepEqual(broke, { status: 'denied', reason: 'insufficient', available: 480 });
    assert.equal(calls, 1);
  } finally {
    budget.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
