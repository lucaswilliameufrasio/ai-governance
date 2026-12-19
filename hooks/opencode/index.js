// OpenCode plugin, loaded from opencode.json(c) "plugins" (see below). Uses the same hook.json as Claude Code, with
// "agent": "opencode" and OpenCode permission actions as keys (bash, edit, ...).
//
// V2: the permission `evaluate` hook runs after the configured rules. Tucano
// may only turn allow/ask into deny; a configured deny never reaches it.
// V1: `tool.execute.before` throws to block. Neither path ever grants.
import { createRequire } from 'node:module';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const require = createRequire(realpathSync(fileURLToPath(import.meta.url)));
const { decide, loadConfig } = require('../decide.cjs');

// Plugins run in OpenCode's shared service, not in the shell that started
// it, so the config path comes from plugin options rather than env:
// {"package": "/path/ai-governance/hooks/opencode", "options": {"config": "/path/hook.json"}}
const configOf = options => loadConfig(typeof options?.config === 'string' ? options.config : undefined);

export default {
  id: 'tucano',
  async setup(ctx) {
    await ctx.permission.hook('evaluate', async event => {
      const result = await decide(String(event.action ?? ''), { config: configOf(ctx.options) });
      if (result.deny) {
        event.effect = 'deny';
        event.message = result.reason;
      }
    });
  },
  async server(_input, options) {
    return {
      'tool.execute.before': async input => {
        const result = await decide(String(input.tool ?? ''), { config: configOf(options) });
        if (result.deny) {
          throw new Error(result.reason);
        }
      },
    };
  },
};
