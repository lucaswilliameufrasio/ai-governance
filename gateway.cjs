// Governed calls: trusted identity -> Guará authorization -> budget hold
// -> execute -> settle (or release on failure). Nothing runs on any error.
//
// `identity.resolve(session)` must return data from a trusted source (an IdP
// session, a signed token already verified by the host), never from the agent.
// It returns {account, nodes}: the budget account and every Guará node in the
// delegation chain (user, agent, sub-agents). All of them must be allowed.
//
// governor() exposes the phases separately for the local API (server.cjs),
// where the call runs in another process; gateway() runs all of them here.
// Reservation keys are scoped by account, so nobody can settle, release or
// probe another account's hold.

function governor({ identity, authorize, budget, now = Date.now }) {
  for (const [name, value] of Object.entries({ identity, authorize, budget })) {
    if (!value) {
      throw new Error(`Missing ${name}`);
    }
  }
  const scoped = (account, key) => {
    if (typeof key !== 'string' || !key || key.length > 128) {
      throw new TypeError('Invalid key');
    }
    return `${account}\u0000${key}`;
  };

  async function resolve(session) {
    const who = await identity.resolve(session);
    if (who?.error) {
      return { denied: { status: 'denied', reason: who.error } };
    }
    if (!who || typeof who.account !== 'string' || !Array.isArray(who.nodes) || !who.nodes.length) {
      return { denied: { status: 'denied', reason: 'unauthenticated' } };
    }
    return { who };
  }

  async function check({ session, version, cap }) {
    const { who, denied } = await resolve(session);
    if (denied) {
      return denied;
    }
    const auth = authorize(version, who.nodes, cap);
    if (!auth.allowed) {
      const index = auth.checks.findIndex(c => !c.decision.allowed);
      const blocked = auth.checks[index];
      return { status: 'denied', reason: 'policy', node: who.nodes[index], path: blocked.path, rule: blocked.rule };
    }
    return { status: 'allowed', who };
  }

  async function admit({ session, version, cap, key, maxCost, ttlMs }) {
    const decision = await check({ session, version, cap });
    if (decision.status !== 'allowed') {
      return decision;
    }
    const hold = budget.reserve({ account: decision.who.account, key: scoped(decision.who.account, key), max: maxCost, ttlMs, now: now() });
    if (!hold.ok) {
      return { status: 'denied', reason: hold.reason, available: hold.available };
    }
    // Same key again: the call already ran or is running elsewhere. Never repeat it.
    if (hold.repeated) {
      return { status: 'duplicate', state: hold.state };
    }
    return { status: 'held', key, account: decision.who.account };
  }

  async function owner(session) {
    const { who, denied } = await resolve(session);
    if (denied) {
      throw Object.assign(new Error(denied.reason), { code: denied.reason });
    }
    return who.account;
  }

  return {
    check: async request => {
      const decision = await check(request);
      return decision.status === 'allowed' ? { status: 'allowed' } : decision;
    },
    admit,
    async settle({ session, key, cost }) {
      const charge = budget.settle(scoped(await owner(session), key), cost);
      return { status: 'settled', charged: cost, overrun: charge.overrun ?? 0, late: charge.late ?? false };
    },
    async release({ session, key }) {
      budget.release(scoped(await owner(session), key));
      return { status: 'released' };
    },
    // In-process flow: admit, run once, settle or release.
    async run({ session, version, cap, key, maxCost, ttlMs, call }) {
      if (typeof call !== 'function') {
        throw new Error('Missing call');
      }
      const admitted = await admit({ session, version, cap, key, maxCost, ttlMs });
      if (admitted.status !== 'held') {
        return admitted;
      }
      const ns = scoped(admitted.account, key);
      let result;
      try {
        result = await call();
      } catch (error) {
        budget.release(ns);
        throw error;
      }
      if (!result || !Number.isSafeInteger(result.cost) || result.cost < 0) {
        // Unknown cost: charge the full hold rather than guessing low.
        const charge = budget.settle(ns, maxCost);
        return { status: 'ok', value: result?.value, charged: maxCost, overrun: charge.overrun, estimated: true };
      }
      const charge = budget.settle(ns, result.cost);
      return { status: 'ok', value: result.value, charged: result.cost, overrun: charge.overrun };
    },
  };
}

function gateway(options) {
  return governor(options).run;
}

module.exports = { gateway, governor };
