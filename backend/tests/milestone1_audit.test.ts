import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { pool } from '../src/db/pool.js';
import { runMigrations } from '../src/db/migrate.js';
import { AuditLogger } from '../src/services/AuditLogger.js';

describe('Milestone 1: Database Schema, Append-Only Triggers & SHA-256 Audit Chain (G5)', () => {
  before(async () => {
    await runMigrations();
  });

  after(async () => {
    await pool.end();
  });

  it('TC-07.5 & TC-09.2: Concurrent AuditLogger writes produce an unbroken SHA-256 hash chain', async () => {
    const writes = Array.from({ length: 15 }, (_, idx) =>
      AuditLogger.log({
        actorId: null,
        action: 'USER_LOGIN',
        details: { batchIdx: idx, source: 'milestone1_concurrency' },
      })
    );
    const results = await Promise.all(writes);
    assert.equal(results.length, 15);

    const verification = await AuditLogger.verifyChainIntegrity();
    assert.equal(verification.chainValid, true);
    assert.equal(verification.brokenSeqId, null);
    assert.ok(verification.checkedCount >= 15);
  });

  it('TC-07.3: PostgreSQL trigger blocks UPDATE on audit_logs', async () => {
    const entry = await AuditLogger.log({
      actorId: null,
      action: 'DOCUMENT_VIEW',
      details: { test: 'update_block' },
    });

    await assert.rejects(
      pool.query("UPDATE audit_logs SET action = 'HACKED' WHERE seq_id = $1", [
        entry.seq_id,
      ]),
      /append-only/i
    );
  });

  it('TC-07.4: PostgreSQL trigger blocks DELETE on audit_logs', async () => {
    const entry = await AuditLogger.log({
      actorId: null,
      action: 'DOCUMENT_DOWNLOAD',
      details: { test: 'delete_block' },
    });

    await assert.rejects(
      pool.query('DELETE FROM audit_logs WHERE seq_id = $1', [entry.seq_id]),
      /append-only/i
    );
  });
});
