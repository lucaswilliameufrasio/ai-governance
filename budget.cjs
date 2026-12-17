// Budget reservations in micro-USD. Reserve the maximum before a call, settle
// the real cost afterwards, release on failure. Writers serialize through
// SQLite's BEGIN IMMEDIATE, including separate processes on the same host.
const { DatabaseSync } = require('node:sqlite');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS budget_accounts(
  id TEXT PRIMARY KEY, limit_micro INTEGER NOT NULL CHECK(limit_micro >= 0),
  spent INTEGER NOT NULL DEFAULT 0, reserved INTEGER NOT NULL DEFAULT 0 CHECK(reserved >= 0));
CREATE TABLE IF NOT EXISTS budget_reservations(
  key TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES budget_accounts(id),
  amount INTEGER NOT NULL CHECK(amount > 0), actual INTEGER,
  state TEXT NOT NULL CHECK(state IN ('reserved','settled','released','expired')),
  expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS budget_open ON budget_reservations(account, state, expires_at);`;

function amount(value, name, allowZero = false) {
  if (!Number.isSafeInteger(value) || value < (allowZero ? 0 : 1)) {
    throw new Error(`Invalid ${name}`);
  }
  return value;
}

function text(value, name) {
  if (typeof value !== 'string' || !value || value.length > 200) {
    throw new Error(`Invalid ${name}`);
  }
  return value;
}

function open(path) {
  const db = new DatabaseSync(path, { timeout: 5000 });
  db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;');
  db.exec(SCHEMA);

  function tx(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function expire(account, now) {
    const stale = db.prepare(`SELECT key, amount FROM budget_reservations
      WHERE account=? AND state='reserved' AND expires_at<=?`).all(account, now);
    for (const row of stale) {
      db.prepare("UPDATE budget_reservations SET state='expired' WHERE key=?").run(row.key);
      db.prepare('UPDATE budget_accounts SET reserved=reserved-? WHERE id=?').run(row.amount, account);
    }
  }

  function finish(key, state, actual) {
    const row = db.prepare('SELECT * FROM budget_reservations WHERE key=?').get(key);
    if (!row) {
      throw new Error('Unknown reservation');
    }
    if (row.state === state && (state !== 'settled' || row.actual === actual)) {
      return { key, state, repeated: true };
    }
    // A late call still happened: charge it even after the hold expired.
    if (row.state === 'expired' && state === 'settled') {
      db.prepare("UPDATE budget_reservations SET state='settled', actual=? WHERE key=?").run(actual, key);
      db.prepare('UPDATE budget_accounts SET spent=spent+? WHERE id=?').run(actual, row.account);
      return { key, state, repeated: false, overrun: actual, late: true };
    }
    if (row.state !== 'reserved') {
      throw new Error(`Reservation already ${row.state}`);
    }
    db.prepare('UPDATE budget_reservations SET state=?, actual=? WHERE key=?').run(state, actual ?? null, key);
    db.prepare('UPDATE budget_accounts SET reserved=reserved-?, spent=spent+? WHERE id=?')
      .run(row.amount, actual ?? 0, row.account);
    // Cost above the reservation is still recorded, then reported.
    return { key, state, repeated: false, overrun: Math.max(0, (actual ?? 0) - row.amount) };
  }

  return {
    setLimit(account, limit) {
      text(account, 'account');
      amount(limit, 'limit', true);
      tx(() => db.prepare(`INSERT INTO budget_accounts(id,limit_micro) VALUES(?,?)
        ON CONFLICT(id) DO UPDATE SET limit_micro=excluded.limit_micro`).run(account, limit));
    },
    reserve({ account, key, max, ttlMs, now = Date.now() }) {
      text(account, 'account');
      text(key, 'key');
      amount(max, 'max');
      amount(ttlMs, 'ttl');
      return tx(() => {
        const existing = db.prepare('SELECT * FROM budget_reservations WHERE key=?').get(key);
        if (existing) {
          if (existing.account !== account || existing.amount !== max) {
            throw new Error('Key reused with different request');
          }
          return { ok: existing.state === 'reserved' || existing.state === 'settled', key, state: existing.state, repeated: true };
        }
        expire(account, now);
        const acct = db.prepare('SELECT * FROM budget_accounts WHERE id=?').get(account);
        if (!acct) {
          return { ok: false, reason: 'no_budget' };
        }
        if (acct.spent + acct.reserved + max > acct.limit_micro) {
          return { ok: false, reason: 'insufficient', available: Math.max(0, acct.limit_micro - acct.spent - acct.reserved) };
        }
        db.prepare("INSERT INTO budget_reservations VALUES(?,?,?,NULL,'reserved',?)").run(key, account, max, now + ttlMs);
        db.prepare('UPDATE budget_accounts SET reserved=reserved+? WHERE id=?').run(max, account);
        return { ok: true, key, state: 'reserved', repeated: false };
      });
    },
    settle(key, actual) {
      text(key, 'key');
      amount(actual, 'actual', true);
      return tx(() => finish(key, 'settled', actual));
    },
    release(key) {
      text(key, 'key');
      return tx(() => finish(key, 'released'));
    },
    account(id) {
      const row = db.prepare('SELECT id, limit_micro, spent, reserved FROM budget_accounts WHERE id=?').get(id);
      return row && { ...row };
    },
    close() {
      db.close();
    },
  };
}

module.exports = { open };
