#!/usr/bin/env node
// Tucano login CLI for the Muira option.
//
//   tucano-auth set-secret < secret.txt   store the client secret in the keyring
//   tucano-auth login [--mfa]             browser login (PKCE, loopback redirect)
//   tucano-auth status                    who is logged in; never prints tokens
//   tucano-auth token                     valid access token on stdout, for hosts
//   tucano-auth logout                    revoke the refresh token and forget it
//
// Config: $TUCANO_MUIRA_CONFIG or ~/.config/tucano/muira.json with
// {"issuer": "...", "clientId": "...", "redirectUri": "http://127.0.0.1:PORT/callback",
//  "keyringService": "tucano",   (optional; separates profiles)
//  "store": "keyring"}           ("file" only where no Secret Service exists: weaker).
// The offline option (localUser) needs no login and does not use this file.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { muiraLogin, storeFor } = require('./login.cjs');

function config() {
  const file = process.env.TUCANO_MUIRA_CONFIG ?? path.join(os.homedir(), '.config/tucano/muira.json');
  const { issuer, clientId, redirectUri, store, keyringService } = JSON.parse(fs.readFileSync(file, 'utf8'));
  return { issuer, clientId, redirectUri, store, keyringService };
}

const USAGE = 'usage: tucano-auth set-secret|login [--mfa]|status|token|logout';

async function main([command, ...flags]) {
  if (!['set-secret', 'login', 'status', 'token', 'logout'].includes(command)) {
    throw new Error(USAGE);
  }
  const { store: kind, keyringService, ...login } = config();
  const store = storeFor({ store: kind, keyringService });
  if (command === 'set-secret') {
    const secret = fs.readFileSync(0, 'utf8').trim();
    if (!secret) {
      throw new Error('Pipe the client secret on stdin');
    }
    store.set('client_secret', secret);
    return console.error(kind === 'file' ? 'Client secret stored in the 0600 file store.' : 'Client secret stored in the keyring.');
  }
  const session = muiraLogin({ ...login, store });
  if (command === 'login') {
    const mfa = flags.includes('--mfa');
    const who = await session.login(mfa ? { acr: 'mfa', maxAge: 43200 } : {});
    return console.error(`Logged in as ${who.sub}${who.amr.includes('mfa') ? ' (mfa)' : ''}.`);
  }
  if (command === 'status') {
    const token = await session.accessToken();
    const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
    return console.log(JSON.stringify({ sub: claims.sub, amr: claims.amr ?? [], expires: new Date(claims.exp * 1000).toISOString() }));
  }
  if (command === 'token') {
    return process.stdout.write(`${await session.accessToken()}\n`);
  }
  if (command === 'logout') {
    await session.logout();
    return console.error('Logged out.');
  }
  throw new Error(USAGE);
}

main(process.argv.slice(2)).catch(error => {
  console.error(error.message);
  process.exit(error.code === 'login_required' ? 3 : 1);
});
