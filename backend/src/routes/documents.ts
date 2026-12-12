import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { Router } from 'express';
import multer from 'multer';
import { z } from 'zod';
import { config } from '../config.js';
import { requireAuth } from '../middleware/auth.js';
import { AccessControlEngine } from '../services/AccessControlEngine.js';
import { AuditLogger } from '../services/AuditLogger.js';
import { AppError } from '../services/AuthService.js';
import { DocumentService } from '../services/DocumentService.js';
import { StorageManager } from '../storage/StorageManager.js';

export const documentsRouter = Router();

// Ensure private temp staging directory exists before multer writes
const uploadStorage = multer.diskStorage({
  destination: async (_req, _file, cb) => {
    try {
      await StorageManager.init();
      cb(null, StorageManager.getTmpDir());
    } catch (err) {
      cb(err as Error, '');
    }
  },
  filename: (_req, _file, cb) => {
    cb(null, `${crypto.randomUUID()}.tmp`);
  },
});

const upload = multer({
  storage: uploadStorage,
  limits: {
    fileSize: config.maxUploadBytes,
    files: 1,
  },
});

const shareSchema = z.object({
  email: z.string().email().max(320),
  permission: z.enum(['VIEW', 'DOWNLOAD']),
});

const revokeSchema = z.object({
  recipientId: z.string().uuid().optional(),
  email: z.string().email().max(320).optional(),
}).refine((v) => Boolean(v.recipientId || v.email), {
  message: 'recipientId or email is required',
});

function sanitizeHeaderFilename(name: string): string {
  return name.replace(/["\r\n\\]/g, '_');
}

function isActiveWebMime(mimeType: string): boolean {
  const lower = mimeType.toLowerCase();
  return (
    lower.includes('html') ||
    lower.includes('svg') ||
    lower.includes('xml') ||
    lower.includes('javascript')
  );
}

documentsRouter.use(requireAuth);

// List owned and shared documents (G1, G4)
documentsRouter.get('/', async (req, res, next) => {
  try {
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    const result = await DocumentService.listDocuments(req.user!.id, q);
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
});

// Upload a new private document (G1, G4)
documentsRouter.post('/', upload.single('file'), async (req, res, next) => {
  const tempPath = req.file?.path;
  try {
    if (!req.file || !tempPath) {
      throw new AppError(400, 'File is required', 'MISSING_FILE');
    }

    const stat = await fs.stat(tempPath);
    if (stat.size <= 0) {
      await StorageManager.cleanupTempFile(tempPath);
      throw new AppError(400, 'Empty (0-byte) files are not permitted', 'EMPTY_FILE');
    }

    const doc = await DocumentService.uploadDocument({
      ownerId: req.user!.id,
      tempFilePath: tempPath,
      originalName: req.file.originalname,
      mimeType: req.file.mimetype,
    });

    res.status(201).json({
      document: {
        id: doc.id,
        ownerId: doc.owner_id,
        title: doc.title,
        mimeType: doc.mime_type,
        sizeBytes: Number(doc.size_bytes),
        sha256Hash: doc.sha256_hash,
        createdAt: doc.created_at,
      },
    });
  } catch (err) {
    await StorageManager.cleanupTempFile(tempPath);
    next(err);
  }
});

// Fetch document metadata (G1)
documentsRouter.get('/:id', async (req, res, next) => {
  try {
    const metadata = await DocumentService.getMetadata(req.user!.id, req.params.id);
    res.status(200).json({ document: metadata });
  } catch (err) {
    next(err);
  }
});

// Inline view endpoint (G1, G2, G3, G5)
documentsRouter.get('/:id/view', async (req, res, next) => {
  try {
    const { document } = await AccessControlEngine.authorizeView(
      req.user!.id,
      req.params.id
    );

    const fileExists = await StorageManager.exists(document.storage_key);
    if (!fileExists) {
      throw new AppError(404, 'Document content not found', 'BLOB_MISSING');
    }

    // Fail-closed G5: Audit log MUST succeed before streaming any bytes
    await AuditLogger.log({
      actorId: req.user!.id,
      action: 'DOCUMENT_VIEW',
      documentId: document.id,
      details: { title: document.title },
    });

    const safeName = sanitizeHeaderFilename(document.title);
    res.setHeader('Content-Type', document.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `inline; filename="${safeName}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    if (isActiveWebMime(document.mime_type)) {
      res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    }

    const stream = StorageManager.createReadStream(document.storage_key);
    stream.on('error', (err) => {
      if (!res.headersSent) {
        next(new AppError(404, 'Document stream unavailable', 'STREAM_ERROR'));
      } else {
        res.destroy(err);
      }
    });
    res.on('close', () => {
      if (!stream.destroyed) stream.destroy();
    });
    stream.pipe(res);
  } catch (err) {
    next(err);
  }
});

// Attachment download endpoint (G1, G2, G3, G5)
documentsRouter.get('/:id/download', async (req, res, next) => {
  try {
    const { document } = await AccessControlEngine.authorizeDownload(
      req.user!.id,
      req.params.id
    );

    const fileExists = await StorageManager.exists(document.storage_key);
    if (!fileExists) {
      throw new AppError(404, 'Document content not found', 'BLOB_MISSING');
    }

    // Fail-closed G5: Audit log MUST succeed before streaming any bytes
    await AuditLogger.log({
      actorId: req.user!.id,
      action: 'DOCUMENT_DOWNLOAD',
      documentId: document.id,
      details: { title: document.title },
    });

    const safeName = sanitizeHeaderFilename(document.title);
    res.setHeader('Content-Type', document.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');

    const stream = StorageManager.createReadStream(document.storage_key);
    stream.on('error', (err) => {
      if (!res.headersSent) {
        next(new AppError(404, 'Document stream unavailable', 'STREAM_ERROR'));
      } else {
        res.destroy(err);
      }
    });
    res.on('close', () => {
      if (!stream.destroyed) stream.destroy();
    });
    stream.pipe(res);
  } catch (err) {
    next(err);
  }
});

// List active shares (Owner only, G4)
documentsRouter.get('/:id/shares', async (req, res, next) => {
  try {
    const shares = await DocumentService.listShares(req.user!.id, req.params.id);
    res.status(200).json({ shares });
  } catch (err) {
    next(err);
  }
});

// Grant or update share permission (Owner only, G3, G4, G5)
documentsRouter.post('/:id/share', async (req, res, next) => {
  try {
    const { email, permission } = shareSchema.parse(req.body);
    const share = await DocumentService.shareDocument({
      ownerId: req.user!.id,
      documentId: req.params.id,
      recipientEmail: email,
      permission,
    });
    res.status(201).json({ share });
  } catch (err) {
    next(err);
  }
});

// Instant revocation (Owner only, G2, G4, G5)
documentsRouter.post('/:id/revoke', async (req, res, next) => {
  try {
    const { recipientId, email } = revokeSchema.parse(req.body);
    const result = await DocumentService.revokeShare({
      ownerId: req.user!.id,
      documentId: req.params.id,
      recipientId,
      recipientEmail: email,
    });
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
});

// Delete document (Owner only, G4, G5)
documentsRouter.delete('/:id', async (req, res, next) => {
  try {
    await DocumentService.deleteDocument(req.user!.id, req.params.id);
    res.status(200).json({ deleted: true });
  } catch (err) {
    next(err);
  }
});

// Read document audit log with live hash-chain verification (Owner or Admin, G4, G5)
documentsRouter.get('/:id/audit', async (req, res, next) => {
  try {
    await AccessControlEngine.authorizeAuditRead(
      req.user!.id,
      req.user!.role,
      req.params.id
    );

    await AuditLogger.log({
      actorId: req.user!.id,
      action: 'AUDIT_VIEW',
      documentId: req.params.id,
      details: {},
    });

    const { logs, verification } = await AuditLogger.getDocumentAuditLogs(
      req.params.id
    );

    res.status(200).json({
      logs: logs.map((l) => ({
        seqId: Number(l.seq_id),
        actorId: l.actor_id,
        actorEmail: l.actor_email ?? null,
        action: l.action,
        documentId: l.document_id,
        targetUserId: l.target_user_id,
        details: l.details_json,
        prevHash: l.prev_hash,
        entryHash: l.entry_hash,
        createdAt: l.created_at,
      })),
      verification,
    });
  } catch (err) {
    next(err);
  }
});

// Verify hash chain integrity endpoint (Owner or Admin, G5)
documentsRouter.get('/:id/audit/verify', async (req, res, next) => {
  try {
    await AccessControlEngine.authorizeAuditRead(
      req.user!.id,
      req.user!.role,
      req.params.id
    );

    const verification = await AuditLogger.verifyChainIntegrity();
    res.status(200).json(verification);
  } catch (err) {
    next(err);
  }
});
