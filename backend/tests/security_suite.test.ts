import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { pool } from '../src/db/pool.js';
import { runMigrations } from '../src/db/migrate.js';
import { AuditLogger } from '../src/services/AuditLogger.js';
import { AuthService } from '../src/services/AuthService.js';
import { StorageManager } from '../src/storage/StorageManager.js';
import { config } from '../src/config.js';

const app = createApp();

const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

async function loginAgent(email: string, password: string) {
  const res = await request(app).post('/api/auth/login').send({ email, password });
  assert.equal(res.status, 200);
  const cookie = res.headers['set-cookie'][0].split(';')[0];
  return {
    cookie,
    get: (url: string) => request(app).get(url).set('Cookie', cookie),
    post: (url: string) => request(app).post(url).set('Cookie', cookie),
    put: (url: string) => request(app).put(url).set('Cookie', cookie),
    delete: (url: string) => request(app).delete(url).set('Cookie', cookie),
  };
}

describe('TrustVault Security & Functional Suite (CAT-01 to CAT-09, CAT-11)', () => {
  const password = 'StrongPassword!2026';
  let aliceId = '';
  let bobId = '';
  let charlieId = '';
  let eveId = '';
  let adminId = '';

  let aliceAgent: Awaited<ReturnType<typeof loginAgent>>;
  let bobAgent: Awaited<ReturnType<typeof loginAgent>>;
  let charlieAgent: Awaited<ReturnType<typeof loginAgent>>;
  let eveAgent: Awaited<ReturnType<typeof loginAgent>>;
  let adminAgent: Awaited<ReturnType<typeof loginAgent>>;

  before(async () => {
    await StorageManager.init();
    await runMigrations();

    // Clean test DB tables (except audit_logs which is append-only; we truncate with trigger disabled only for clean test setup)
    await pool.query('ALTER TABLE audit_logs DISABLE TRIGGER trg_prevent_audit_log_truncate');
    await pool.query('TRUNCATE TABLE sharing_permissions, documents, sessions, users, audit_logs RESTART IDENTITY CASCADE');
    await pool.query('ALTER TABLE audit_logs ENABLE TRIGGER trg_prevent_audit_log_truncate');

    const alice = await AuthService.register('owner@trustvault.io', password, 'USER');
    const bob = await AuthService.register('collaborator@trustvault.io', password, 'USER');
    const charlie = await AuthService.register('collaborator2@trustvault.io', password, 'USER');
    const eve = await AuthService.register('attacker@trustvault.io', password, 'USER');
    const admin = await AuthService.register('admin@trustvault.io', password, 'ADMIN');

    aliceId = alice.id;
    bobId = bob.id;
    charlieId = charlie.id;
    eveId = eve.id;
    adminId = admin.id;

    aliceAgent = await loginAgent('owner@trustvault.io', password);
    bobAgent = await loginAgent('collaborator@trustvault.io', password);
    charlieAgent = await loginAgent('collaborator2@trustvault.io', password);
    eveAgent = await loginAgent('attacker@trustvault.io', password);
    adminAgent = await loginAgent('admin@trustvault.io', password);
  });

  after(async () => {
    await pool.end();
  });

  // =========================================================================
  // CAT-01: Authentication, Passwords & Session Lifecycle (G1, G5)
  // =========================================================================
  describe('CAT-01: Authentication & Stateful Sessions', () => {
    it('TC-01.1 & TC-01.2: Registers unique user and rejects case-insensitive duplicate', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({ email: 'NewUser@trustvault.io', password });
      assert.equal(res.status, 201);
      assert.equal(res.body.user.email, 'newuser@trustvault.io');

      const dup = await request(app)
        .post('/api/auth/register')
        .send({ email: 'NEWUSER@trustvault.io', password });
      assert.equal(dup.status, 409);
    });

    it('TC-01.3: Login sets HttpOnly, Secure, SameSite=Strict cookie', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({ email: 'owner@trustvault.io', password });
      assert.equal(res.status, 200);
      const setCookie = res.headers['set-cookie']?.[0] || '';
      assert.match(setCookie, /HttpOnly/i);
      assert.match(setCookie, /Secure/i);
      assert.match(setCookie, /SameSite=Strict/i);
    });

    it('TC-01.4: Invalid password returns 401 and logs LOGIN_FAILED', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({ email: 'owner@trustvault.io', password: 'WrongPassword123!' });
      assert.equal(res.status, 401);

      const logRes = await pool.query(
        "SELECT action FROM audit_logs WHERE action = 'LOGIN_FAILED' AND actor_id = $1",
        [aliceId]
      );
      assert.ok((logRes.rowCount ?? 0) >= 1);
    });

    it('TC-01.5: Unauthenticated requests return 401', async () => {
      const r1 = await request(app).get('/api/documents');
      const r2 = await request(app).post('/api/documents');
      const r3 = await request(app).get(`/api/documents/${crypto.randomUUID()}/view`);
      assert.equal(r1.status, 401);
      assert.equal(r2.status, 401);
      assert.equal(r3.status, 401);
    });

    it('TC-01.6: Logout invalidates session cookie server-side', async () => {
      const tempAgent = await loginAgent('owner@trustvault.io', password);
      const okBefore = await tempAgent.get('/api/auth/me');
      assert.equal(okBefore.status, 200);

      // Capture cookie string
      const loginRes = await request(app)
        .post('/api/auth/login')
        .send({ email: 'owner@trustvault.io', password });
      const cookie = loginRes.headers['set-cookie'][0].split(';')[0];

      const logoutRes = await request(app)
        .post('/api/auth/logout')
        .set('Cookie', cookie);
      assert.equal(logoutRes.status, 200);

      const replay = await request(app)
        .get('/api/documents')
        .set('Cookie', cookie);
      assert.equal(replay.status, 401);
    });

    it('TC-01.7 & TC-01.8: Expired and tampered session cookies are rejected with 401', async () => {
      const loginRes = await request(app)
        .post('/api/auth/login')
        .send({ email: 'owner@trustvault.io', password });
      const rawCookie = loginRes.headers['set-cookie'][0].split(';')[0];
      const sessionId = rawCookie.split('=')[1];

      // Tamper 1 char
      const tampered = sessionId.slice(0, -1) + (sessionId.endsWith('0') ? '1' : '0');
      const rTamper = await request(app)
        .get('/api/documents')
        .set('Cookie', `${config.sessionCookieName}=${tampered}`);
      assert.equal(rTamper.status, 401);

      // Expire in DB
      await pool.query(
        "UPDATE sessions SET expires_at = NOW() - INTERVAL '1 hour' WHERE session_id = $1",
        [sessionId]
      );
      const rExpired = await request(app)
        .get('/api/documents')
        .set('Cookie', rawCookie);
      assert.equal(rExpired.status, 401);
    });
  });

  // =========================================================================
  // CAT-02 & CAT-03: Private Upload, Isolation, IDOR / BOLA (G1, G4)
  // =========================================================================
  describe('CAT-02 & CAT-03: Upload Isolation & IDOR Prevention', () => {
    let docAId = '';
    const contentA = Buffer.from('Confidential Board Deck Content 2026');
    const expectedSha = crypto.createHash('sha256').update(contentA).digest('hex');

    it('TC-02.1, TC-02.2, TC-02.4: Private-by-default upload, UUIDv4, SHA-256 integrity', async () => {
      const up = await aliceAgent
        .post('/api/documents')
        .attach('file', contentA, { filename: 'board_deck.pdf', contentType: 'application/pdf' });
      assert.equal(up.status, 201);
      docAId = up.body.document.id;
      assert.match(docAId, UUID_V4_RE);
      assert.equal(up.body.document.ownerId, aliceId);
      assert.equal(up.body.document.sha256Hash, expectedSha);

      const shares = await pool.query(
        'SELECT 1 FROM sharing_permissions WHERE document_id = $1',
        [docAId]
      );
      assert.equal(shares.rowCount, 0);

      const dl = await aliceAgent.get(`/api/documents/${docAId}/download`).buffer(true);
      assert.equal(dl.status, 200);
      assert.equal(
        crypto.createHash('sha256').update(dl.body).digest('hex'),
        expectedSha
      );
    });

    it('TC-02.3: Direct static storage URLs are unreachable (404)', async () => {
      const res1 = await aliceAgent.get(`/uploads/${docAId}`);
      const res2 = await aliceAgent.get(`/storage/${docAId}`);
      const res3 = await aliceAgent.get(`/private_storage/${docAId}`);
      assert.equal(res1.status, 404);
      assert.equal(res2.status, 404);
      assert.equal(res3.status, 404);
    });

    it('TC-02.6: Empty 0-byte file is rejected with 400', async () => {
      const up = await aliceAgent
        .post('/api/documents')
        .attach('file', Buffer.alloc(0), { filename: 'empty.txt', contentType: 'text/plain' });
      assert.equal(up.status, 400);
    });

    it('TC-03.1 - TC-03.5: Eve (outsider) gets 403 on view, download, metadata, and empty lists', async () => {
      const v = await eveAgent.get(`/api/documents/${docAId}/view`);
      const d = await eveAgent.get(`/api/documents/${docAId}/download`);
      const m = await eveAgent.get(`/api/documents/${docAId}`);
      const list = await eveAgent.get('/api/documents');
      assert.equal(v.status, 403);
      assert.equal(d.status, 403);
      assert.equal(m.status, 403);
      assert.equal(list.status, 200);
      assert.equal(list.body.owned.length, 0);
      assert.equal(list.body.shared.length, 0);

      // Attempt owner_id override in body
      const override = await eveAgent
        .post(`/api/documents/${docAId}/share`)
        .send({ email: 'attacker@trustvault.io', permission: 'DOWNLOAD', owner_id: eveId });
      assert.equal(override.status, 403);
    });
  });

  // =========================================================================
  // CAT-04, CAT-05, CAT-06: Sharing, Granular Permissions, Revoke, Owner-Only
  // =========================================================================
  describe('CAT-04, CAT-05 & CAT-06: Granular Sharing, Instant Revocation & Owner Gate', () => {
    let docId = '';

    before(async () => {
      const up = await aliceAgent
        .post('/api/documents')
        .attach('file', Buffer.from('Secret Q4 Merger Terms'), {
          filename: 'merger_q4.txt',
          contentType: 'text/plain',
        });
      assert.equal(up.status, 201);
      docId = up.body.document.id;
    });

    it('TC-05.5 & TC-06.6: Rejects invalid permission enum and self-share with 400', async () => {
      const badPerm = await aliceAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'collaborator@trustvault.io', permission: 'ADMIN' });
      assert.equal(badPerm.status, 400);

      const selfShare = await aliceAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'owner@trustvault.io', permission: 'VIEW' });
      assert.equal(selfShare.status, 400);
    });

    it('TC-05.1 & TC-05.2: VIEW user can /view (inline, nosniff, no-store) but gets 403 on /download', async () => {
      const grant = await aliceAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'collaborator@trustvault.io', permission: 'VIEW' });
      assert.equal(grant.status, 201);

      const viewRes = await bobAgent.get(`/api/documents/${docId}/view`);
      assert.equal(viewRes.status, 200);
      assert.match(viewRes.headers['content-disposition'] || '', /^inline/i);
      assert.equal(viewRes.headers['x-content-type-options'], 'nosniff');
      assert.match(viewRes.headers['cache-control'] || '', /no-store/i);

      const dlRes = await bobAgent.get(`/api/documents/${docId}/download`);
      assert.equal(dlRes.status, 403);
    });

    it('TC-06.1 - TC-06.4: Non-owners cannot reshare, revoke, or delete', async () => {
      // Upgrade Bob to DOWNLOAD
      await aliceAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'collaborator@trustvault.io', permission: 'DOWNLOAD' });

      // Share with Charlie too
      await aliceAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'collaborator2@trustvault.io', permission: 'VIEW' });

      const reshare = await bobAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'attacker@trustvault.io', permission: 'VIEW' });
      assert.equal(reshare.status, 403);

      const revokeOther = await bobAgent
        .post(`/api/documents/${docId}/revoke`)
        .send({ recipientId: charlieId });
      assert.equal(revokeOther.status, 403);

      const delByBob = await bobAgent.delete(`/api/documents/${docId}`);
      assert.equal(delByBob.status, 403);

      const delByEve = await eveAgent.delete(`/api/documents/${docId}`);
      assert.equal(delByEve.status, 403);
    });

    it('TC-05.3 & TC-05.4: DOWNLOAD allows both; live downgrade to VIEW blocks /download immediately', async () => {
      const dlOk = await bobAgent.get(`/api/documents/${docId}/download`);
      assert.equal(dlOk.status, 200);
      assert.match(dlOk.headers['content-disposition'] || '', /^attachment/i);

      // Downgrade Bob to VIEW
      await aliceAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'collaborator@trustvault.io', permission: 'VIEW' });

      const dlBlocked = await bobAgent.get(`/api/documents/${docId}/download`);
      assert.equal(dlBlocked.status, 403);

      const viewStillOk = await bobAgent.get(`/api/documents/${docId}/view`);
      assert.equal(viewStillOk.status, 200);
    });

    it('TC-04.1 - TC-04.6: Instant revocation blocks Bob immediately while Charlie keeps access, then re-grant works', async () => {
      const start = performance.now();
      const rev = await aliceAgent
        .post(`/api/documents/${docId}/revoke`)
        .send({ recipientId: bobId });
      assert.equal(rev.status, 200);

      const postRevokeView = await bobAgent.get(`/api/documents/${docId}/view`);
      const elapsed = performance.now() - start;
      assert.equal(postRevokeView.status, 403);
      assert.ok(elapsed < 500, `Revocation check took ${elapsed}ms`);

      const bobList = await bobAgent.get('/api/documents');
      assert.equal(
        bobList.body.shared.some((d: { id: string }) => d.id === docId),
        false
      );

      // Charlie still has access
      const charlieView = await charlieAgent.get(`/api/documents/${docId}/view`);
      assert.equal(charlieView.status, 200);

      // Re-grant Bob
      const regrant = await aliceAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'collaborator@trustvault.io', permission: 'VIEW' });
      assert.equal(regrant.status, 201);
      const bobRegained = await bobAgent.get(`/api/documents/${docId}/view`);
      assert.equal(bobRegained.status, 200);
    });

    it('TC-06.5: Owner deletes shared document and collaborators lose access', async () => {
      const del = await aliceAgent.delete(`/api/documents/${docId}`);
      assert.equal(del.status, 200);

      const bobAfter = await bobAgent.get(`/api/documents/${docId}/view`);
      assert.equal(bobAfter.status, 404);
    });
  });

  // =========================================================================
  // CAT-07 & CAT-08: Audit Trail, Tamper Detection & Adversarial Inputs
  // =========================================================================
  describe('CAT-07 & CAT-08: Audit Trail, Tamper Detection & Input Hardening', () => {
    let docId = '';

    before(async () => {
      const up = await aliceAgent
        .post('/api/documents')
        .attach('file', Buffer.from('<script>alert(1)</script>'), {
          filename: '../../../../etc/passwd',
          contentType: 'text/html',
        });
      assert.equal(up.status, 201);
      docId = up.body.document.id;
    });

    it('TC-08.1 & TC-08.3: Path traversal sanitized and HTML served with CSP sandbox', async () => {
      const meta = await aliceAgent.get(`/api/documents/${docId}`);
      assert.equal(meta.status, 200);
      assert.equal(meta.body.document.title, 'passwd');

      const view = await aliceAgent.get(`/api/documents/${docId}/view`);
      assert.equal(view.status, 200);
      assert.equal(
        view.headers['content-security-policy'],
        "default-src 'none'; sandbox"
      );
      assert.equal(view.headers['x-content-type-options'], 'nosniff');
    });

    it('TC-08.4: SQL injection in ?q= search is safely parameterized', async () => {
      const res = await eveAgent.get("/api/documents?q=' OR 1=1 --");
      assert.equal(res.status, 200);
      assert.equal(res.body.owned.length, 0);
      assert.equal(res.body.shared.length, 0);
    });

    it('TC-07.2 & TC-07.7: No audit mutation endpoints; only owner & admin can read audit log', async () => {
      const putRes = await aliceAgent.put(`/api/documents/${docId}/audit`).send({});
      const delRes = await aliceAgent.delete(`/api/documents/${docId}/audit`);
      assert.equal(putRes.status, 404);
      assert.equal(delRes.status, 404);

      const bobAudit = await bobAgent.get(`/api/documents/${docId}/audit`);
      const eveAudit = await eveAgent.get(`/api/documents/${docId}/audit`);
      assert.equal(bobAudit.status, 403);
      assert.equal(eveAudit.status, 403);

      const aliceAudit = await aliceAgent.get(`/api/documents/${docId}/audit`);
      const adminAudit = await adminAgent.get(`/api/documents/${docId}/audit`);
      assert.equal(aliceAudit.status, 200);
      assert.equal(adminAudit.status, 200);
      assert.equal(aliceAudit.body.verification.chainValid, true);
    });

    it('TC-07.6: Out-of-band DB tamper is detected by /audit/verify', async () => {
      const rowRes = await pool.query(
        'SELECT seq_id, actor_id FROM audit_logs ORDER BY seq_id ASC LIMIT 1'
      );
      const targetSeqId = Number(rowRes.rows[0].seq_id);
      const origActor = rowRes.rows[0].actor_id;

      await pool.query('ALTER TABLE audit_logs DISABLE TRIGGER trg_prevent_audit_log_update_delete');
      await pool.query('UPDATE audit_logs SET actor_id = $1 WHERE seq_id = $2', [
        eveId,
        targetSeqId,
      ]);

      const verifyRes = await aliceAgent.get(`/api/documents/${docId}/audit/verify`);
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.body.chainValid, false);
      assert.equal(verifyRes.body.brokenSeqId, targetSeqId);

      // Restore so subsequent tests have clean chain
      await pool.query('UPDATE audit_logs SET actor_id = $1 WHERE seq_id = $2', [
        origActor,
        targetSeqId,
      ]);
      await pool.query('ALTER TABLE audit_logs ENABLE TRIGGER trg_prevent_audit_log_update_delete');

      const restored = await aliceAgent.get(`/api/documents/${docId}/audit/verify`);
      assert.equal(restored.body.chainValid, true);
    });
  });

  // =========================================================================
  // CAT-09 & CAT-11: Concurrency Races & Fail-Closed Fault Injection
  // =========================================================================
  describe('CAT-09 & CAT-11: Concurrency & Fail-Closed Resilience', () => {
    it('TC-09.1: 49 parallel downloads + 1 concurrent revoke race never bypasses revocation', async () => {
      const up = await aliceAgent
        .post('/api/documents')
        .attach('file', Buffer.from('Race Condition Test Payload'), {
          filename: 'race.txt',
          contentType: 'text/plain',
        });
      const docId = up.body.document.id;

      await aliceAgent
        .post(`/api/documents/${docId}/share`)
        .send({ email: 'collaborator@trustvault.io', permission: 'DOWNLOAD' });

      const downloadPromises = Array.from({ length: 49 }, () =>
        bobAgent.get(`/api/documents/${docId}/download`)
      );
      const revokePromise = aliceAgent
        .post(`/api/documents/${docId}/revoke`)
        .send({ recipientId: bobId });

      const results = await Promise.all([...downloadPromises, revokePromise]);
      const revokeRes = results[results.length - 1];
      assert.equal(revokeRes.status, 200);

      // Every subsequent request after revoke completes MUST be 403
      const postRace = await bobAgent.get(`/api/documents/${docId}/download`);
      assert.equal(postRace.status, 403);

      // Chain must remain 100% intact
      const chain = await AuditLogger.verifyChainIntegrity();
      assert.equal(chain.chainValid, true);
    });

    it('TC-09.3: Simultaneous duplicate share grants are idempotent via UNIQUE constraint', async () => {
      const up = await aliceAgent
        .post('/api/documents')
        .attach('file', Buffer.from('Duplicate Share Test'), {
          filename: 'dup_share.txt',
          contentType: 'text/plain',
        });
      const docId = up.body.document.id;

      const [r1, r2] = await Promise.all([
        aliceAgent
          .post(`/api/documents/${docId}/share`)
          .send({ email: 'collaborator@trustvault.io', permission: 'VIEW' }),
        aliceAgent
          .post(`/api/documents/${docId}/share`)
          .send({ email: 'collaborator@trustvault.io', permission: 'VIEW' }),
      ]);

      assert.equal(r1.status, 201);
      assert.equal(r2.status, 201);

      const countRes = await pool.query(
        'SELECT COUNT(*)::int AS cnt FROM sharing_permissions WHERE document_id = $1 AND recipient_id = $2',
        [docId, bobId]
      );
      assert.equal(countRes.rows[0].cnt, 1);
    });

    it('TC-11.2: Missing blob on disk returns clean 404 without leaking server filesystem path', async () => {
      const up = await aliceAgent
        .post('/api/documents')
        .attach('file', Buffer.from('Missing blob test'), {
          filename: 'missing_blob.txt',
          contentType: 'text/plain',
        });
      const docId = up.body.document.id;

      const keyRes = await pool.query<{ storage_key: string }>(
        'SELECT storage_key FROM documents WHERE id = $1',
        [docId]
      );
      await StorageManager.deleteFile(keyRes.rows[0].storage_key);

      const view = await aliceAgent.get(`/api/documents/${docId}/view`);
      assert.equal(view.status, 404);
      assert.equal(JSON.stringify(view.body).includes(config.storageDir), false);
    });
  });
});
