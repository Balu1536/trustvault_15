import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { config } from '../config.js';

const UUID_V4_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export class StorageManager {
  private static rootDir = path.resolve(config.storageDir);
  private static tmpDir = path.resolve(config.storageDir, '.tmp');

  static async init(): Promise<void> {
    await fsp.mkdir(this.rootDir, { recursive: true });
    await fsp.mkdir(this.tmpDir, { recursive: true });
  }

  static getTmpDir(): string {
    return this.tmpDir;
  }

  /**
   * Sanitizes user-supplied filenames for safe display (prevents path traversal & control chars).
   * Actual disk storage NEVER uses the user-supplied filename.
   */
  static sanitizeFilename(rawName: string): string {
    const base = path.basename(rawName.replace(/\\/g, '/'));
    const cleaned = base
      .replace(/[\x00-\x1f\x7f]/g, '')
      .replace(/\.\.+/g, '.')
      .trim();
    const safe = cleaned || 'untitled_document';
    return safe.slice(0, 255);
  }

  /**
   * Resolves a storageKey safely within the private storage root.
   */
  static resolveSafePath(storageKey: string): string {
    if (!UUID_V4_REGEX.test(storageKey)) {
      throw new Error('Invalid storage key format');
    }
    const resolved = path.resolve(this.rootDir, storageKey);
    if (!resolved.startsWith(this.rootDir + path.sep)) {
      throw new Error('Path traversal attempt detected');
    }
    return resolved;
  }

  /**
   * Computes SHA-256 hash of a file via streaming (bounded memory).
   */
  static async computeFileSha256(filePath: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const hash = crypto.createHash('sha256');
      const stream = fs.createReadStream(filePath);
      stream.on('data', (chunk) => hash.update(chunk));
      stream.on('end', () => resolve(hash.digest('hex')));
      stream.on('error', reject);
    });
  }

  /**
   * Moves a validated temp upload into isolated private storage under a UUIDv4 key.
   */
  static async commitTempFile(tempFilePath: string): Promise<{
    storageKey: string;
    sha256Hash: string;
    sizeBytes: number;
  }> {
    await this.init();
    const stat = await fsp.stat(tempFilePath);
    if (stat.size <= 0) {
      throw new Error('Empty file');
    }

    const storageKey = crypto.randomUUID();
    const destPath = this.resolveSafePath(storageKey);
    const sha256Hash = await this.computeFileSha256(tempFilePath);
    await fsp.rename(tempFilePath, destPath);

    return {
      storageKey,
      sha256Hash,
      sizeBytes: stat.size,
    };
  }

  static async exists(storageKey: string): Promise<boolean> {
    try {
      const resolved = this.resolveSafePath(storageKey);
      await fsp.access(resolved, fs.constants.R_OK);
      return true;
    } catch {
      return false;
    }
  }

  static createReadStream(storageKey: string): fs.ReadStream {
    const resolved = this.resolveSafePath(storageKey);
    return fs.createReadStream(resolved);
  }

  static async deleteFile(storageKey: string): Promise<void> {
    try {
      const resolved = this.resolveSafePath(storageKey);
      await fsp.unlink(resolved);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
    }
  }

  static async cleanupTempFile(tempFilePath?: string): Promise<void> {
    if (!tempFilePath) return;
    try {
      await fsp.unlink(tempFilePath);
    } catch {
      // ignore if already removed
    }
  }
}
