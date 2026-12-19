#!/usr/bin/env node
// Claude Code PreToolUse hook. Register in settings.json:
//   {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
//     {"type": "command", "command": "node /path/ai-governance/hooks/claude-code.cjs"}]}]}}
//
// Prints a deny decision when Tucano refuses; prints nothing otherwise, so
// Claude Code's own permission prompts still apply (never "allow").
const { decide } = require('./decide.cjs');

async function main() {
  let input = '';
  for await (const chunk of process.stdin) {
    input += chunk;
  }
  const event = JSON.parse(input);
  const result = await decide(String(event.tool_name ?? ''));
  if (result.warning) {
    process.stderr.write(`${result.warning}\n`);
  }
  if (result.deny) {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: result.reason },
    }));
  }
}

main().catch(error => {
  // Malformed input or broken config: block (exit 2 = blocking error).
  process.stderr.write(`Tucano hook: ${error.message}\n`);
  process.exit(2);
});
