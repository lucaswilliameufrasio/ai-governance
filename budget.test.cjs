const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const budget = require('./budget.cjs');

function tempDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tucano-budget-'));
  return { dir, file: path.join(dir, 'budget.sqlite') };
}

test('reserve, settle, release, idempotency and expiry', () => {
  const { dir, file } = tempDb();
  const b = budget.open(file);
  try {
    b.setLimit('dev', 10_000);
    assert.equal(b.reserve({ account: 'dev', key: 'a', max: 6000, ttlMs: 1000, now: 0 }).ok, true);
    assert.equal(b.reserve({ account: 'dev', key: 'a', max: 6000, ttlMs: 1000, now: 0 }).repeated, true);
    assert.throws(() => b.reserve({ account: 'dev', key: 'a', max: 5, ttlMs: 1000, now: 0 }), /different request/);
    assert.deepEqual(b.reserve({ account: 'dev', key: 'b', max: 5000, ttlMs: 1000, now: 0 }),
      { ok: false, reason: 'insufficient', available: 4000 });
    assert.equal(b.settle('a', 1500).overrun, 0);
    assert.equal(b.settle('a', 1500).repeated, true);
    assert.throws(() => b.settle('a', 1600), /already settled/);
    assert.deepEqual(b.account('dev'), { id: 'dev', limit_micro: 10_000, spent: 1500, reserved: 0 });
    assert.equal(b.reserve({ account: 'dev', key: 'c', max: 8000, ttlMs: 1000, now: 10 }).ok, true);
    assert.equal(b.release('c').state, 'released');
    assert.equal(b.release('c').repeated, true);
    assert.equal(b.reserve({ account: 'dev', key: 'd', max: 8500, ttlMs: 100, now: 20 }).ok, true);
    // The hold expires; a new request after the TTL sees the funds again.
    assert.equal(b.reserve({ account: 'dev', key: 'e', max: 8500, ttlMs: 100, now: 200 }).ok, true);
    const late = b.settle('d', 700);
    assert.equal(late.late, true);
    assert.equal(b.account('dev').spent, 2200);
    assert.equal(b.reserve({ account: 'none', key: 'f', max: 1, ttlMs: 1 }).reason, 'no_budget');
    assert.throws(() => b.reserve({ account: 'dev', key: 'g', max: 0.5, ttlMs: 1 }), /Invalid max/);
  } finally {
    b.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('eight processes racing never exceed the budget', async () => {
  const { dir, file } = tempDb();
  const setup = budget.open(file);
  setup.setLimit('team', 10_000);
  setup.close();
  const worker = `
    const b = require(${JSON.stringify(path.join(__dirname, 'budget.cjs'))}).open(process.argv[1]);
    let ok = 0;
    for (let i = 0; i < 50; i++) {
      if (b.reserve({ account: 'team', key: process.argv[2] + '-' + i, max: 250, ttlMs: 60000 }).ok) ok++;
    }
    b.close();
    process.stdout.write(String(ok));`;
  try {
    const runs = Array.from({ length: 8 }, (_, w) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['-e', worker, file, `w${w}`]);
      let out = '';
      child.stdout.on('data', d => { out += d; });
      child.on('exit', code => (code === 0 ? resolve(Number(out)) : reject(new Error(`worker ${code}`))));
    }));
    const accepted = (await Promise.all(runs)).reduce((a, b) => a + b, 0);
    assert.equal(accepted, 40);
    const check = budget.open(file);
    assert.deepEqual(check.account('team'), { id: 'team', limit_micro: 10_000, spent: 0, reserved: 10_000 });
    check.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
