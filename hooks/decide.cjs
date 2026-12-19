// Shared harness logic: map a tool to a Guará capability and ask the local
// Tucano API. The answer is only ever "deny" or "no objection": Tucano never
// grants anything the harness would otherwise ask the user about.
//
// Config: $TUCANO_HOOK_CONFIG or ~/.config/tucano/hook.json
// {
//   "agent": "claude-code",              // label from this launcher's config
//   "caps": {"Bash": 20, "Write": 21, "Edit": 21, "mcp__*": 30},
//   "unmapped": "deny",                  // or "pass": tools without a cap
//   "onError": "deny",                   // or "pass": Tucano down or no login
//   "muira": true,                       // send the tucano-auth access token (or a muira.json path)
//   "socket": "optional"
// }
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { request, defaultSocket } = require('../server.cjs');

function loadConfig(file = process.env.TUCANO_HOOK_CONFIG ?? path.join(os.homedir(), '.config/tucano/hook.json')) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

// Exact name first, then the longest matching `prefix*` pattern.
function capFor(caps, tool) {
  if (Object.hasOwn(caps, tool)) {
    return caps[tool];
  }
  let best = null;
  for (const [pattern, cap] of Object.entries(caps)) {
    if (pattern.endsWith('*') && tool.startsWith(pattern.slice(0, -1)) && (!best || pattern.length > best[0].length)) {
      best = [pattern, cap];
    }
  }
  return best ? best[1] : undefined;
}

// `muira: true` uses the default tucano-auth config; a string is its path
// (harness services do not inherit the shell's environment).
async function muiraToken(muira) {
  const { muiraLogin, storeFor } = require('../login.cjs');
  const file = typeof muira === 'string' ? muira
    : process.env.TUCANO_MUIRA_CONFIG ?? path.join(os.homedir(), '.config/tucano/muira.json');
  const { issuer, clientId, redirectUri, ...storage } = JSON.parse(fs.readFileSync(file, 'utf8'));
  return muiraLogin({ issuer, clientId, redirectUri, store: storeFor(storage) }).accessToken();
}

// Returns {deny: false} or {deny: true, reason}.
async function decide(tool, { config = loadConfig(), token = muiraToken, send = request } = {}) {
  const fail = reason => (config.onError === 'pass' ? { deny: false, warning: reason } : { deny: true, reason });
  const cap = capFor(config.caps ?? {}, tool);
  if (cap === undefined) {
    return config.unmapped === 'pass' ? { deny: false } : { deny: true, reason: `Tucano: ferramenta sem capacidade mapeada (${tool})` };
  }
  let bearer;
  if (config.muira) {
    try {
      bearer = await token(config.muira);
    } catch (error) {
      return fail(error.code === 'login_required' ? 'Tucano: faça login com `tucano-auth login`' : 'Tucano: não foi possível obter o token do Muira');
    }
  }
  let reply;
  try {
    reply = await send(config.socket ?? defaultSocket(), 'POST', '/v1/authorize', { body: { agents: [config.agent], cap }, token: bearer });
  } catch {
    return fail('Tucano indisponível');
  }
  if (reply.status !== 200) {
    return fail(`Tucano recusou o pedido (${reply.body.error ?? reply.status})`);
  }
  if (reply.body.status === 'allowed') {
    return { deny: false };
  }
  const why = reply.body.reason === 'policy'
    ? `política nega a capacidade ${cap} para o nó ${reply.body.node} (caminho ${reply.body.path.join(' → ')})`
    : reply.body.reason;
  return { deny: true, reason: `Tucano: ${tool} bloqueado: ${why}` };
}

module.exports = { decide, capFor, loadConfig };
