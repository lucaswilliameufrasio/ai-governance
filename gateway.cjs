// One governed call: trusted identity -> Guará authorization -> budget hold
// -> execute -> settle (or release on failure). Nothing runs on any error.
//
// `identity.resolve(session)` must return data from a trusted source (an IdP
// session, a signed token already verified by the host), never from the agent.
// It returns {account, nodes}: the budget account and every Guará node in the
// delegation chain (user, agent, sub-agents). All of them must be allowed.
function gateway({ identity, authorize, budget, now = Date.now }) {
  for (const [name, value] of Object.entries({ identity, authorize, budget })) {
    if (!value) {
      throw new Error(`Missing ${name}`);
    }
  }
  return async function run({ session, version, cap, key, maxCost, ttlMs, call }) {
    if (typeof call !== 'function') {
      throw new Error('Missing call');
    }
    const who = await identity.resolve(session);
    if (who?.error) {
      return { status: 'denied', reason: who.error };
    }
    if (!who || typeof who.account !== 'string' || !Array.isArray(who.nodes) || !who.nodes.length) {
      return { status: 'denied', reason: 'unauthenticated' };
    }
    const auth = authorize(version, who.nodes, cap);
    if (!auth.allowed) {
      const index = auth.checks.findIndex(check => !check.decision.allowed);
      const blocked = auth.checks[index];
      return { status: 'denied', reason: 'policy', node: who.nodes[index], path: blocked.path, rule: blocked.rule };
    }
    const hold = budget.reserve({ account: who.account, key, max: maxCost, ttlMs, now: now() });
    if (!hold.ok) {
      return { status: 'denied', reason: hold.reason, available: hold.available };
    }
    // Same key again: the call already ran or is running elsewhere. Never repeat it.
    if (hold.repeated) {
      return { status: 'duplicate', state: hold.state };
    }
    let result;
    try {
      result = await call();
    } catch (error) {
      budget.release(key);
      throw error;
    }
    if (!result || !Number.isSafeInteger(result.cost) || result.cost < 0) {
      // Unknown cost: charge the full hold rather than guessing low.
      const charge = budget.settle(key, maxCost);
      return { status: 'ok', value: result?.value, charged: maxCost, overrun: charge.overrun, estimated: true };
    }
    const charge = budget.settle(key, result.cost);
    return { status: 'ok', value: result.value, charged: result.cost, overrun: charge.overrun };
  };
}

module.exports = { gateway };
