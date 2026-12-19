// Caller must bind all identities and the action using the approved dictionary.
function authorizer({ client }, binary, database) {
  const read = client(binary, database, 'reader');
  return function authorize(version, nodes, cap) {
    if (!Array.isArray(nodes) || !nodes.length) {
      throw new Error('Missing identity');
    }
    const checks = read(nodes.map(node => ({op:'explain', version, node, cap})));
    return {allowed: checks.every(check => check.decision.allowed === true), checks};
  };
}
// Current published policy version (0 before the first publish).
function headReader({ client }, binary, database) {
  const read = client(binary, database, 'reader');
  return () => read([{ op: 'head' }])[0].version;
}

module.exports = { authorizer, headReader };
