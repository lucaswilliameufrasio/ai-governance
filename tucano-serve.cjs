#!/usr/bin/env node
// Starts the Tucano local API (server.cjs) from a JSON config:
// $TUCANO_SERVER_CONFIG or ~/.config/tucano/server.json
//
// {
//   "identity": "muira",                      // or "local" (OS user, offline)
//   "muira": {"issuer": "https://auth.lucaswilliameufrasio.com", "audience": "<client id>",
//             "requireMfa": false, "maxAgeSeconds": 43200},
//   "bindings": {"<muira sub or OS user>": {"account": "lucas", "node": 1}},
//   "agents": {"claude-code": 30, "opencode": 31, "grok": 32},
//   "guara": {"binary": "/path/guara", "database": "/path/policy.sqlite"},
//   "budget": {"database": "~/.local/state/tucano/budget.sqlite", "limits": {"lucas": 5000000}},
//   "socket": "optional; default $XDG_RUNTIME_DIR/tucano/api.sock"
// }
//
// `limits` is the source of truth: each start writes these limits.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { serve, defaultSocket } = require('./server.cjs');
const { governor } = require('./gateway.cjs');
const { localUser, muira } = require('./identity.cjs');
const { authorizer, headReader } = require('./guara.cjs');
const budgetStore = require('./budget.cjs');

const home = p => (typeof p === 'string' && p.startsWith('~/') ? path.join(os.homedir(), p.slice(2)) : p);

function load() {
  const file = process.env.TUCANO_SERVER_CONFIG ?? path.join(os.homedir(), '.config/tucano/server.json');
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function build(config) {
  const { bindings = {}, agents = {} } = config;
  let identity;
  if (config.identity === 'muira') {
    identity = muira({ ...config.muira, bindings, agents });
  } else if (config.identity === 'local') {
    identity = localUser({ bindings, agents });
  } else {
    throw new Error('identity must be "muira" or "local"');
  }
  const sdk = require(path.join(path.dirname(home(config.guara.binary)), '../../sdk/guara.cjs'));
  const binary = home(config.guara.binary);
  const database = home(config.guara.database);
  const dbPath = home(config.budget.database);
  fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
  const budget = budgetStore.open(dbPath);
  for (const [account, limit] of Object.entries(config.budget.limits ?? {})) {
    budget.setLimit(account, limit);
  }
  const gov = governor({ identity, authorize: authorizer(sdk, binary, database), budget });
  return { gov, head: headReader(sdk, binary, database), budget };
}

async function main() {
  const config = load();
  const { gov, head, budget } = build(config);
  const socketPath = home(config.socket) ?? defaultSocket();
  const log = entry => process.stderr.write(`${JSON.stringify({ t: new Date().toISOString(), ...entry })}\n`);
  const server = await serve({ gov, head, socketPath, log });
  let version = null;
  try {
    version = head();
  } catch (error) {
    // No policy published yet, or Guará broken: keep serving, every decision
    // answers 503 until it recovers.
    log({ warning: `policy unavailable: ${error.message}` });
  }
  log({ listening: socketPath, identity: config.identity, version });
  const stop = () => server.close(() => {
    budget.close();
    process.exit(0);
  });
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (require.main === module) {
  main().catch(error => {
    console.error(error.message);
    process.exit(1);
  });
}

module.exports = { build };
