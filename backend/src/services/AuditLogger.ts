import crypto from 'node:crypto';
import type pg from 'pg';
import { pool } from '../db/pool.js';

export type AuditAction =
  | 'USER_REGISTER'
  | 'USER_LOGIN'
  | 'LOGIN_FAILED'
  | 'USER_LOGOUT'
  | 'DOCUMENT_UPLOAD'
  | 'SHARE_GRANT'
  | 'SHARE_REVOKE'
  | 'DOCUMENT_VIEW'
  | 'DOCUMENT_DOWNLOAD'
  | 'DOCUMENT_DELETE'
  | 'ACCESS_DENIED'
  | 'ACCESS_DENIED_REVOKED'
  | 'AUDIT_VIEW';

export interface AuditLogInput {
  actorId: string | null;
  action: AuditAction;
  documentId?: string | null;
  targetUserId?: string | null;
  details?: Record<string, unknown>;
}

export interface AuditLogRow {
  seq_id: string; // pg returns BIGINT as string
  actor_id: string | null;
  actor_email?: string | null;
  action: string;
  document_id: string | null;
  target_user_id: string | null;
  details_json: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at: Date;
}

export interface ChainVerificationResult {
  chainValid: boolean;
  checkedCount: number;
  brokenSeqId: number | null;
  reason?: string;
}

export const GENESIS_HASH = '0'.repeat(64);
const AUDIT_LOCK_ID = 987654321;

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    if (obj[key] !== undefined) {
      sorted[key] = canonicalize(obj[key]);
    }
  }
  return sorted;
}

export function computeEntryHash(params: {
  createdAtIso: string;
  actorId: string | null;
  action: string;
  documentId: string | null;
  targetUserId: string | null;
  details: Record<string, unknown>;
  prevHash: string;
}): string {
  const payload = [
    params.createdAtIso,
    params.actorId ?? 'SYSTEM',
    params.action,
    params.documentId ?? 'NONE',
    params.targetUserId ?? 'NONE',
    JSON.stringify(canonicalize(params.details)),
    params.prevHash,
  ].join('|');

  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

export class AuditLogger {
  /**
   * Atomically appends one tamper-evident entry to audit_logs using a
   * PostgreSQL transaction-scoped advisory lock to serialize hash chaining.
   */
  static async log(
    input: AuditLogInput,
    existingClient?: pg.PoolClient
  ): Promise<AuditLogRow> {
    const ownClient = !existingClient;
    const client = existingClient ?? (await pool.connect());

    try {
      if (ownClient) {
        await client.query('BEGIN');
      }

      // Serialize concurrent hash-chain writes across all transactions
      await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK_ID]);

      const prevRes = await client.query<{ entry_hash: string }>(
        'SELECT entry_hash FROM audit_logs ORDER BY seq_id DESC LIMIT 1'
      );
      const prevHash =
        prevRes.rows.length > 0 ? prevRes.rows[0].entry_hash : GENESIS_HASH;

      const createdAt = new Date();
      const details = (canonicalize(input.details ?? {}) ?? {}) as Record<
        string,
        unknown
      >;

      const entryHash = computeEntryHash({
        createdAtIso: createdAt.toISOString(),
        actorId: input.actorId,
        action: input.action,
        documentId: input.documentId ?? null,
        targetUserId: input.targetUserId ?? null,
        details,
        prevHash,
      });

      const insertRes = await client.query<AuditLogRow>(
        `INSERT INTO audit_logs (
           actor_id, action, document_id, target_user_id, details_json, prev_hash, entry_hash, created_at
         ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)
         RETURNING seq_id, actor_id, action, document_id, target_user_id, details_json, prev_hash, entry_hash, created_at`,
        [
          input.actorId,
          input.action,
          input.documentId ?? null,
          input.targetUserId ?? null,
          JSON.stringify(details),
          prevHash,
          entryHash,
          createdAt,
        ]
      );

      if (ownClient) {
        await client.query('COMMIT');
      }

      return insertRes.rows[0];
    } catch (err) {
      if (ownClient) {
        await client.query('ROLLBACK').catch(() => {});
      }
      throw err;
    } finally {
      if (ownClient) {
        client.release();
      }
    }
  }

  /**
   * Verifies the entire SHA-256 hash chain from genesis to the latest row.
   */
  static async verifyChainIntegrity(): Promise<ChainVerificationResult> {
    const res = await pool.query<AuditLogRow>(
      `SELECT seq_id, actor_id, action, document_id, target_user_id, details_json, prev_hash, entry_hash, created_at
       FROM audit_logs
       ORDER BY seq_id ASC`
    );

    let expectedPrevHash = GENESIS_HASH;

    for (const row of res.rows) {
      const seqNum = Number(row.seq_id);
      if (row.prev_hash !== expectedPrevHash) {
        return {
          chainValid: false,
          checkedCount: res.rows.length,
          brokenSeqId: seqNum,
          reason: `prev_hash mismatch at seq_id ${seqNum}`,
        };
      }

      const recomputed = computeEntryHash({
        createdAtIso: new Date(row.created_at).toISOString(),
        actorId: row.actor_id,
        action: row.action,
        documentId: row.document_id,
        targetUserId: row.target_user_id,
        details: (row.details_json ?? {}) as Record<string, unknown>,
        prevHash: row.prev_hash,
      });

      if (row.entry_hash !== recomputed) {
        return {
          chainValid: false,
          checkedCount: res.rows.length,
          brokenSeqId: seqNum,
          reason: `entry_hash mismatch at seq_id ${seqNum}`,
        };
      }

      expectedPrevHash = row.entry_hash;
    }

    return {
      chainValid: true,
      checkedCount: res.rows.length,
      brokenSeqId: null,
    };
  }

  /**
   * Fetches audit entries for a specific document along with live chain verification.
   */
  static async getDocumentAuditLogs(documentId: string): Promise<{
    logs: AuditLogRow[];
    verification: ChainVerificationResult;
  }> {
    const [logsRes, verification] = await Promise.all([
      pool.query<AuditLogRow>(
        `SELECT a.seq_id, a.actor_id, u.email AS actor_email, a.action,
                a.document_id, a.target_user_id, a.details_json,
                a.prev_hash, a.entry_hash, a.created_at
         FROM audit_logs a
         LEFT JOIN users u ON u.id = a.actor_id
         WHERE a.document_id = $1
         ORDER BY a.seq_id DESC`,
        [documentId]
      ),
      AuditLogger.verifyChainIntegrity(),
    ]);

    return {
      logs: logsRes.rows,
      verification,
    };
  }
}
