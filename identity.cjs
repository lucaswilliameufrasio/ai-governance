// Identity resolvers for gateway.cjs. Both return {account, nodes} or
// {error: reason}. Agent names come from the trusted launcher, never from
// the model; each maps to a Guará node in local configuration.
const crypto = require('node:crypto');
const os = require('node:os');

function agentNodes(agents, names) {
  const list = names ?? [];
  if (!Array.isArray(list)) {
    return null;
  }
  const nodes = [];
  for (const name of list) {
    if (!Object.hasOwn(agents, name)) {
      return null;
    }
    nodes.push(agents[name]);
  }
  return nodes;
}

function bound(binding, agents, session) {
  if (!binding) {
    return { error: 'unknown_subject' };
  }
  const chain = agentNodes(agents, session?.agents);
  if (!chain) {
    return { error: 'unknown_agent' };
  }
  return { account: binding.account, nodes: [binding.node, ...chain] };
}

// Option 1: single user, offline. The OS account running the trusted launcher
// is the identity. Use only on a machine the user controls.
function localUser({ bindings, agents = {}, user = () => os.userInfo().username }) {
  return {
    resolve(session) {
      const name = user();
      return bound(Object.hasOwn(bindings, name) ? bindings[name] : null, agents, session);
    },
  };
}

function b64json(part) {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

function checkIssuer(issuer) {
  const url = new URL(issuer);
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new Error('Issuer must be https');
  }
}

// Verifies Muira JWT signatures and the shared claims: RS256 only, `kid` in
// the JWKS, `iss`, `aud`, `exp`, string `sub`. Callers check token kind.
function jwtVerifier({ issuer, audience, fetch = globalThis.fetch, now = () => Date.now(), leewaySeconds = 30 }) {
  checkIssuer(issuer);
  if (typeof audience !== 'string' || !audience) {
    throw new Error('Missing audience');
  }
  let keys = new Map();
  let jwksUri = null;
  let lastFetch = -Infinity;

  async function json(url) {
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`Muira returned ${response.status} for ${url}`);
    }
    return response.json();
  }

  async function refresh() {
    if (!jwksUri) {
      const discovery = await json(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
      if (discovery.issuer !== issuer) {
        throw new Error('Issuer mismatch in discovery');
      }
      jwksUri = discovery.jwks_uri;
    }
    const jwks = await json(jwksUri);
    const next = new Map();
    for (const jwk of jwks.keys ?? []) {
      // Ignore key types we do not use (e.g. AKP / ML-DSA-44), per RFC 7517.
      if (jwk.kty !== 'RSA' || !jwk.kid || !jwk.n || !jwk.e || (jwk.use && jwk.use !== 'sig')) {
        continue;
      }
      try {
        next.set(jwk.kid, crypto.createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e }, format: 'jwk' }));
      } catch {
        continue;
      }
    }
    keys = next;
    lastFetch = now();
  }

  async function key(kid) {
    if (!keys.has(kid) && now() - lastFetch > 60_000) {
      await refresh(); // unknown kid: re-fetch, at most once a minute
    }
    return keys.get(kid);
  }

  return async function verify(token) {
    const parts = typeof token === 'string' ? token.split('.') : [];
    if (parts.length !== 3) {
      return { error: 'invalid_token' };
    }
    let header;
    let claims;
    try {
      header = b64json(parts[0]);
      claims = b64json(parts[1]);
    } catch {
      return { error: 'invalid_token' };
    }
    if (header.alg !== 'RS256' || typeof header.kid !== 'string') {
      return { error: 'invalid_token' };
    }
    const publicKey = await key(header.kid);
    if (!publicKey) {
      return { error: 'invalid_token' };
    }
    const ok = crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`),
      publicKey, Buffer.from(parts[2], 'base64url'));
    if (!ok) {
      return { error: 'invalid_token' };
    }
    const t = Math.floor(now() / 1000);
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (claims.iss !== issuer || !aud.includes(audience) || !Number.isFinite(claims.exp) ||
        claims.exp + leewaySeconds < t || typeof claims.sub !== 'string') {
      return { error: 'invalid_token' };
    }
    return { claims };
  };
}

// Option 2: Muira (OIDC). Verifies a Muira access token the host already
// obtained (see login.cjs). Only `token_use: "access"` is accepted: id tokens
// are for the client that logged in, never bearer credentials, and machine
// tokens have no user. Users are keyed by `sub`, never by email.
function muira({
  issuer, audience, bindings, agents = {}, requireMfa = false, maxAgeSeconds,
  fetch = globalThis.fetch, now = () => Date.now(), leewaySeconds = 30,
}) {
  const verifyJwt = jwtVerifier({ issuer, audience, fetch, now, leewaySeconds });

  async function verify(token) {
    const checked = await verifyJwt(token);
    if (checked.error) {
      return checked;
    }
    const { claims } = checked;
    if (claims.token_use === 'machine') {
      return { error: 'machine_token' };
    }
    if (claims.token_use !== 'access') {
      return { error: 'invalid_token' };
    }
    if (requireMfa) {
      const t = Math.floor(now() / 1000);
      const amr = Array.isArray(claims.amr) ? claims.amr : [];
      const fresh = maxAgeSeconds === undefined ||
        (Number.isFinite(claims.auth_time) && t - claims.auth_time <= maxAgeSeconds);
      if (!amr.includes('mfa') || !fresh) {
        return { error: 'mfa_required' };
      }
    }
    return { claims };
  }

  return {
    async resolve(session) {
      const checked = await verify(session?.token);
      if (checked.error) {
        return checked;
      }
      const sub = checked.claims.sub;
      return bound(Object.hasOwn(bindings, sub) ? bindings[sub] : null, agents, session);
    },
  };
}

module.exports = { localUser, muira, jwtVerifier, checkIssuer };
