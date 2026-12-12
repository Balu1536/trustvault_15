import { pool } from '../db/pool.js';
import { AuditLogger } from './AuditLogger.js';
import { AppError, type UserRole } from './AuthService.js';

export type SharePermission = 'VIEW' | 'DOWNLOAD';

export interface DocumentRecord {
  id: string;
  owner_id: string;
  title: string;
  storage_key: string;
  mime_type: string;
  size_bytes: string;
  sha256_hash: string;
  created_at: Date;
}

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class AccessControlEngine {
  static assertValidUuid(id: string, label = 'document ID'): void {
    if (!UUID_REGEX.test(id)) {
      throw new AppError(400, `Invalid ${label}`, 'INVALID_ID');
    }
  }

  private static async wasPreviouslyRevoked(
    documentId: string,
    userId: string
  ): Promise<boolean> {
    const res = await pool.query(
      `SELECT 1 FROM audit_logs
       WHERE document_id = $1 AND target_user_id = $2 AND action = 'SHARE_REVOKE'
       LIMIT 1`,
      [documentId, userId]
    );
    return (res.rowCount ?? 0) > 0;
  }

  private static async getDocumentAndShare(
    documentId: string,
    userId: string
  ): Promise<{
    document: DocumentRecord | null;
    sharePermission: SharePermission | null;
  }> {
    this.assertValidUuid(documentId);

    const docRes = await pool.query<DocumentRecord>(
      `SELECT id, owner_id, title, storage_key, mime_type, size_bytes, sha256_hash, created_at
       FROM documents
       WHERE id = $1`,
      [documentId]
    );

    if (docRes.rows.length === 0) {
      return { document: null, sharePermission: null };
    }

    const shareRes = await pool.query<{ permission: SharePermission }>(
      `SELECT permission
       FROM sharing_permissions
       WHERE document_id = $1 AND recipient_id = $2`,
      [documentId, userId]
    );

    return {
      document: docRes.rows[0],
      sharePermission: shareRes.rows[0]?.permission ?? null,
    };
  }

  /**
   * Evaluates VIEW (or higher) access synchronously against live PostgreSQL state (G1, G2, G3).
   */
  static async authorizeView(
    userId: string,
    documentId: string
  ): Promise<{
    document: DocumentRecord;
    effectivePermission: 'OWNER' | SharePermission;
  }> {
    const { document, sharePermission } = await this.getDocumentAndShare(
      documentId,
      userId
    );

    if (!document) {
      throw new AppError(404, 'Document not found', 'NOT_FOUND');
    }

    if (document.owner_id === userId) {
      return { document, effectivePermission: 'OWNER' };
    }

    if (sharePermission === 'VIEW' || sharePermission === 'DOWNLOAD') {
      return { document, effectivePermission: sharePermission };
    }

    const revoked = await this.wasPreviouslyRevoked(documentId, userId);
    await AuditLogger.log({
      actorId: userId,
      action: revoked ? 'ACCESS_DENIED_REVOKED' : 'ACCESS_DENIED',
      documentId,
      details: {
        endpoint: 'view',
        reason: revoked ? 'REVOKED' : 'NO_PERMISSION',
      },
    });

    throw new AppError(
      403,
      'You no longer have permission to view this document',
      'ACCESS_REVOKED'
    );
  }

  /**
   * Evaluates DOWNLOAD access synchronously against live PostgreSQL state (G1, G2, G3).
   */
  static async authorizeDownload(
    userId: string,
    documentId: string
  ): Promise<{
    document: DocumentRecord;
    effectivePermission: 'OWNER' | 'DOWNLOAD';
  }> {
    const { document, sharePermission } = await this.getDocumentAndShare(
      documentId,
      userId
    );

    if (!document) {
      throw new AppError(404, 'Document not found', 'NOT_FOUND');
    }

    if (document.owner_id === userId) {
      return { document, effectivePermission: 'OWNER' };
    }

    if (sharePermission === 'DOWNLOAD') {
      return { document, effectivePermission: 'DOWNLOAD' };
    }

    if (sharePermission === 'VIEW') {
      await AuditLogger.log({
        actorId: userId,
        action: 'ACCESS_DENIED',
        documentId,
        details: {
          endpoint: 'download',
          reason: 'INSUFFICIENT_PERMISSION',
          actualPermission: 'VIEW',
        },
      });
      throw new AppError(
        403,
        'Download permission is required for this document',
        'INSUFFICIENT_PERMISSION'
      );
    }

    const revoked = await this.wasPreviouslyRevoked(documentId, userId);
    await AuditLogger.log({
      actorId: userId,
      action: revoked ? 'ACCESS_DENIED_REVOKED' : 'ACCESS_DENIED',
      documentId,
      details: {
        endpoint: 'download',
        reason: revoked ? 'REVOKED' : 'NO_PERMISSION',
      },
    });

    throw new AppError(
      403,
      'You no longer have permission to download this document',
      'ACCESS_REVOKED'
    );
  }

  /**
   * Enforces strict owner-only control (G4) for share, revoke, and delete.
   */
  static async authorizeOwner(
    userId: string,
    documentId: string,
    actionContext: string
  ): Promise<DocumentRecord> {
    this.assertValidUuid(documentId);

    const docRes = await pool.query<DocumentRecord>(
      `SELECT id, owner_id, title, storage_key, mime_type, size_bytes, sha256_hash, created_at
       FROM documents
       WHERE id = $1`,
      [documentId]
    );

    if (docRes.rows.length === 0) {
      throw new AppError(404, 'Document not found', 'NOT_FOUND');
    }

    const document = docRes.rows[0];
    if (document.owner_id !== userId) {
      await AuditLogger.log({
        actorId: userId,
        action: 'ACCESS_DENIED',
        documentId,
        details: {
          endpoint: actionContext,
          reason: 'OWNER_ONLY',
        },
      });
      throw new AppError(
        403,
        'Only the document owner can perform this action',
        'OWNER_ONLY'
      );
    }

    return document;
  }

  /**
   * Enforces owner OR ADMIN access for audit log inspection (G4, G5).
   */
  static async authorizeAuditRead(
    userId: string,
    userRole: UserRole,
    documentId: string
  ): Promise<DocumentRecord> {
    this.assertValidUuid(documentId);

    const docRes = await pool.query<DocumentRecord>(
      `SELECT id, owner_id, title, storage_key, mime_type, size_bytes, sha256_hash, created_at
       FROM documents
       WHERE id = $1`,
      [documentId]
    );

    if (docRes.rows.length === 0) {
      throw new AppError(404, 'Document not found', 'NOT_FOUND');
    }

    const document = docRes.rows[0];
    if (document.owner_id !== userId && userRole !== 'ADMIN') {
      await AuditLogger.log({
        actorId: userId,
        action: 'ACCESS_DENIED',
        documentId,
        details: {
          endpoint: 'audit',
          reason: 'OWNER_OR_ADMIN_ONLY',
        },
      });
      throw new AppError(
        403,
        'Only the document owner or an administrator can view audit logs',
        'FORBIDDEN'
      );
    }

    return document;
  }
}
