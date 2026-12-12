import crypto from 'node:crypto';
import { pool } from '../db/pool.js';
import { StorageManager } from '../storage/StorageManager.js';
import { AuditLogger } from './AuditLogger.js';
import { AppError } from './AuthService.js';
import {
  AccessControlEngine,
  type SharePermission,
} from './AccessControlEngine.js';

export interface ShareRecipientSummary {
  recipientId: string;
  email: string;
  permission: SharePermission;
  grantedAt: Date;
}

export class DocumentService {
  static async uploadDocument(params: {
    ownerId: string;
    tempFilePath: string;
    originalName: string;
    mimeType: string;
  }) {
    const title = StorageManager.sanitizeFilename(params.originalName);
    let committed: {
      storageKey: string;
      sha256Hash: string;
      sizeBytes: number;
    } | null = null;

    const client = await pool.connect();
    try {
      committed = await StorageManager.commitTempFile(params.tempFilePath);
      const docId = crypto.randomUUID();

      await client.query('BEGIN');

      const res = await client.query(
        `INSERT INTO documents (id, owner_id, title, storage_key, mime_type, size_bytes, sha256_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, owner_id, title, mime_type, size_bytes, sha256_hash, created_at`,
        [
          docId,
          params.ownerId,
          title,
          committed.storageKey,
          params.mimeType || 'application/octet-stream',
          committed.sizeBytes,
          committed.sha256Hash,
        ]
      );

      await AuditLogger.log(
        {
          actorId: params.ownerId,
          action: 'DOCUMENT_UPLOAD',
          documentId: docId,
          details: {
            title,
            sizeBytes: committed.sizeBytes,
            sha256Hash: committed.sha256Hash,
          },
        },
        client
      );

      await client.query('COMMIT');
      return res.rows[0];
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      await StorageManager.cleanupTempFile(params.tempFilePath);
      if (committed) {
        await StorageManager.deleteFile(committed.storageKey).catch(() => {});
      }
      throw err;
    } finally {
      client.release();
    }
  }

  static async listDocuments(userId: string, searchQuery?: string) {
    const q = searchQuery?.trim();
    const hasSearch = Boolean(q && q.length > 0);
    const searchPattern = hasSearch ? `%${q}%` : null;

    const ownedRes = await pool.query<{
      id: string;
      title: string;
      mime_type: string;
      size_bytes: string;
      sha256_hash: string;
      created_at: Date;
      share_count: string;
    }>(
      `SELECT d.id, d.title, d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
              COUNT(sp.id)::text AS share_count
       FROM documents d
       LEFT JOIN sharing_permissions sp ON sp.document_id = d.id
       WHERE d.owner_id = $1
         AND ($2::text IS NULL OR d.title ILIKE $2)
       GROUP BY d.id
       ORDER BY d.created_at DESC`,
      [userId, searchPattern]
    );

    const sharedRes = await pool.query<{
      id: string;
      title: string;
      mime_type: string;
      size_bytes: string;
      sha256_hash: string;
      created_at: Date;
      permission: SharePermission;
      owner_email: string;
    }>(
      `SELECT d.id, d.title, d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
              sp.permission, u.email AS owner_email
       FROM sharing_permissions sp
       JOIN documents d ON d.id = sp.document_id
       JOIN users u ON u.id = d.owner_id
       WHERE sp.recipient_id = $1
         AND ($2::text IS NULL OR d.title ILIKE $2)
       ORDER BY sp.granted_at DESC`,
      [userId, searchPattern]
    );

    return {
      owned: ownedRes.rows.map((r) => ({
        id: r.id,
        title: r.title,
        mimeType: r.mime_type,
        sizeBytes: Number(r.size_bytes),
        sha256Hash: r.sha256_hash,
        createdAt: r.created_at,
        shareCount: Number(r.share_count),
        isOwner: true,
        canDownload: true,
      })),
      shared: sharedRes.rows.map((r) => ({
        id: r.id,
        title: r.title,
        mimeType: r.mime_type,
        sizeBytes: Number(r.size_bytes),
        sha256Hash: r.sha256_hash,
        createdAt: r.created_at,
        permission: r.permission,
        ownerEmail: r.owner_email,
        isOwner: false,
        canDownload: r.permission === 'DOWNLOAD',
      })),
    };
  }

  static async getMetadata(userId: string, documentId: string) {
    const { document, effectivePermission } =
      await AccessControlEngine.authorizeView(userId, documentId);

    const ownerRes = await pool.query<{ email: string }>(
      'SELECT email FROM users WHERE id = $1',
      [document.owner_id]
    );

    const isOwner = effectivePermission === 'OWNER';
    const canDownload = isOwner || effectivePermission === 'DOWNLOAD';

    return {
      id: document.id,
      title: document.title,
      mimeType: document.mime_type,
      sizeBytes: Number(document.size_bytes),
      sha256Hash: document.sha256_hash,
      createdAt: document.created_at,
      ownerEmail: ownerRes.rows[0]?.email ?? 'unknown',
      isOwner,
      permission: effectivePermission,
      canDownload,
    };
  }

  static async listShares(ownerId: string, documentId: string) {
    await AccessControlEngine.authorizeOwner(ownerId, documentId, 'list_shares');

    const res = await pool.query<{
      recipient_id: string;
      email: string;
      permission: SharePermission;
      granted_at: Date;
    }>(
      `SELECT sp.recipient_id, u.email, sp.permission, sp.granted_at
       FROM sharing_permissions sp
       JOIN users u ON u.id = sp.recipient_id
       WHERE sp.document_id = $1
       ORDER BY sp.granted_at DESC`,
      [documentId]
    );

    return res.rows.map((r) => ({
      recipientId: r.recipient_id,
      email: r.email,
      permission: r.permission,
      grantedAt: r.granted_at,
    }));
  }

  static async shareDocument(params: {
    ownerId: string;
    documentId: string;
    recipientEmail: string;
    permission: SharePermission;
  }) {
    await AccessControlEngine.authorizeOwner(
      params.ownerId,
      params.documentId,
      'share'
    );

    const normalizedEmail = params.recipientEmail.trim().toLowerCase();
    const userRes = await pool.query<{ id: string; email: string }>(
      'SELECT id, email FROM users WHERE LOWER(email) = LOWER($1)',
      [normalizedEmail]
    );

    if (userRes.rows.length === 0) {
      throw new AppError(404, 'Recipient user not found', 'USER_NOT_FOUND');
    }

    const recipient = userRes.rows[0];
    if (recipient.id === params.ownerId) {
      throw new AppError(
        400,
        'Document owner already has full access and cannot self-share',
        'SELF_SHARE_FORBIDDEN'
      );
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      const shareRes = await client.query<{
        id: string;
        permission: SharePermission;
        granted_at: Date;
      }>(
        `INSERT INTO sharing_permissions (document_id, recipient_id, permission, granted_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (document_id, recipient_id)
         DO UPDATE SET permission = EXCLUDED.permission,
                       granted_by = EXCLUDED.granted_by,
                       granted_at = NOW()
         RETURNING id, permission, granted_at`,
        [params.documentId, recipient.id, params.permission, params.ownerId]
      );

      await AuditLogger.log(
        {
          actorId: params.ownerId,
          action: 'SHARE_GRANT',
          documentId: params.documentId,
          targetUserId: recipient.id,
          details: {
            recipientEmail: recipient.email,
            permission: params.permission,
          },
        },
        client
      );

      await client.query('COMMIT');

      return {
        id: shareRes.rows[0].id,
        recipientId: recipient.id,
        email: recipient.email,
        permission: shareRes.rows[0].permission,
        grantedAt: shareRes.rows[0].granted_at,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  static async revokeShare(params: {
    ownerId: string;
    documentId: string;
    recipientId?: string;
    recipientEmail?: string;
  }) {
    await AccessControlEngine.authorizeOwner(
      params.ownerId,
      params.documentId,
      'revoke'
    );

    let targetUserId = params.recipientId;
    if (!targetUserId && params.recipientEmail) {
      const userRes = await pool.query<{ id: string }>(
        'SELECT id FROM users WHERE LOWER(email) = LOWER($1)',
        [params.recipientEmail.trim().toLowerCase()]
      );
      targetUserId = userRes.rows[0]?.id;
    }

    if (!targetUserId) {
      throw new AppError(404, 'Target recipient not found', 'USER_NOT_FOUND');
    }

    AccessControlEngine.assertValidUuid(targetUserId, 'recipient ID');

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      const delRes = await client.query(
        `DELETE FROM sharing_permissions
         WHERE document_id = $1 AND recipient_id = $2
         RETURNING id`,
        [params.documentId, targetUserId]
      );

      await AuditLogger.log(
        {
          actorId: params.ownerId,
          action: 'SHARE_REVOKE',
          documentId: params.documentId,
          targetUserId,
          details: {
            revokedCount: delRes.rowCount ?? 0,
          },
        },
        client
      );

      await client.query('COMMIT');
      return { revoked: (delRes.rowCount ?? 0) > 0 };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  static async deleteDocument(ownerId: string, documentId: string) {
    const document = await AccessControlEngine.authorizeOwner(
      ownerId,
      documentId,
      'delete'
    );

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      await client.query('DELETE FROM documents WHERE id = $1 AND owner_id = $2', [
        documentId,
        ownerId,
      ]);

      await AuditLogger.log(
        {
          actorId: ownerId,
          action: 'DOCUMENT_DELETE',
          documentId,
          details: { title: document.title },
        },
        client
      );

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    // Remove binary from private storage after DB commit
    await StorageManager.deleteFile(document.storage_key);
  }
}
