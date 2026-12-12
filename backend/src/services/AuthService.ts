import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { pool } from '../db/pool.js';
import { config } from '../config.js';
import { AuditLogger } from './AuditLogger.js';

export type UserRole = 'USER' | 'ADMIN';

export interface AuthUser {
  id: string;
  email: string;
  role: UserRole;
}

export class AppError extends Error {
  constructor(
    public statusCode: number,
    message: string,
    public code?: string
  ) {
    super(message);
    this.name = 'AppError';
  }
}

const DUMMY_BCRYPT_HASH =
  '$2a$12$C6UzMDM.H6dfI/f/IKcEeO9u6M6p4v1wF8V7V3g5E6F7G8H9I0J1K';

export class AuthService {
  static normalizeEmail(email: string): string {
    return email.trim().toLowerCase();
  }

  static async register(
    rawEmail: string,
    password: string,
    role: UserRole = 'USER'
  ): Promise<AuthUser> {
    const email = this.normalizeEmail(rawEmail);
    const passwordHash = await bcrypt.hash(password, 12);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      const existing = await client.query(
        'SELECT 1 FROM users WHERE LOWER(email) = LOWER($1)',
        [email]
      );
      if (existing.rowCount && existing.rowCount > 0) {
        await client.query('ROLLBACK');
        throw new AppError(409, 'An account with this email already exists', 'EMAIL_EXISTS');
      }

      const res = await client.query<AuthUser>(
        `INSERT INTO users (email, password_hash, role)
         VALUES ($1, $2, $3)
         RETURNING id, email, role`,
        [email, passwordHash, role]
      );
      const user = res.rows[0];

      await AuditLogger.log(
        {
          actorId: user.id,
          action: 'USER_REGISTER',
          details: { email: user.email, role: user.role },
        },
        client
      );

      await client.query('COMMIT');
      return user;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err instanceof AppError) throw err;
      if ((err as { code?: string })?.code === '23505') {
        throw new AppError(409, 'An account with this email already exists', 'EMAIL_EXISTS');
      }
      throw err;
    } finally {
      client.release();
    }
  }

  static async login(
    rawEmail: string,
    password: string,
    ipAddress: string
  ): Promise<{ user: AuthUser; sessionId: string; expiresAt: Date }> {
    const email = this.normalizeEmail(rawEmail);

    const userRes = await pool.query<{
      id: string;
      email: string;
      password_hash: string | null;
      role: UserRole;
    }>(
      'SELECT id, email, password_hash, role FROM users WHERE LOWER(email) = LOWER($1)',
      [email]
    );

    const userRow = userRes.rows[0];
    const hashToCompare = userRow?.password_hash ?? DUMMY_BCRYPT_HASH;
    const valid = await bcrypt.compare(password, hashToCompare);

    if (!userRow || !userRow.password_hash || !valid) {
      await AuditLogger.log({
        actorId: userRow ? userRow.id : null,
        action: 'LOGIN_FAILED',
        details: { email, ipAddress },
      });
      throw new AppError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
    }

    const sessionId = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + config.sessionTtlMs);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      await client.query(
        `INSERT INTO sessions (session_id, user_id, expires_at, ip_address)
         VALUES ($1, $2, $3, $4)`,
        [sessionId, userRow.id, expiresAt, ipAddress]
      );

      await AuditLogger.log(
        {
          actorId: userRow.id,
          action: 'USER_LOGIN',
          details: { ipAddress },
        },
        client
      );

      await client.query('COMMIT');

      return {
        user: {
          id: userRow.id,
          email: userRow.email,
          role: userRow.role,
        },
        sessionId,
        expiresAt,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  static async loginOrRegisterWithGoogle(
    rawEmail: string,
    googleSub: string,
    ipAddress: string
  ): Promise<{ user: AuthUser; sessionId: string; expiresAt: Date }> {
    const email = this.normalizeEmail(rawEmail);
    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      const existingRes = await client.query<{
        id: string;
        email: string;
        role: UserRole;
        google_sub: string | null;
      }>(
        'SELECT id, email, role, google_sub FROM users WHERE google_sub = $1 OR LOWER(email) = LOWER($2) LIMIT 1',
        [googleSub, email]
      );

      let user: AuthUser;
      if (existingRes.rows.length > 0) {
        const row = existingRes.rows[0];
        if (!row.google_sub) {
          await client.query('UPDATE users SET google_sub = $1 WHERE id = $2', [
            googleSub,
            row.id,
          ]);
        }
        user = { id: row.id, email: row.email, role: row.role };
      } else {
        const inserted = await client.query<AuthUser>(
          `INSERT INTO users (email, password_hash, role, google_sub)
           VALUES ($1, NULL, 'USER', $2)
           RETURNING id, email, role`,
          [email, googleSub]
        );
        user = inserted.rows[0];
        await AuditLogger.log(
          {
            actorId: user.id,
            action: 'USER_REGISTER',
            details: { email: user.email, provider: 'google' },
          },
          client
        );
      }

      const sessionId = crypto.randomBytes(32).toString('hex');
      const expiresAt = new Date(Date.now() + config.sessionTtlMs);

      await client.query(
        `INSERT INTO sessions (session_id, user_id, expires_at, ip_address)
         VALUES ($1, $2, $3, $4)`,
        [sessionId, user.id, expiresAt, ipAddress]
      );

      await AuditLogger.log(
        {
          actorId: user.id,
          action: 'USER_LOGIN',
          details: { ipAddress, provider: 'google' },
        },
        client
      );

      await client.query('COMMIT');
      return { user, sessionId, expiresAt };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  static async validateSession(sessionId: string): Promise<AuthUser | null> {
    if (!/^[a-f0-9]{64}$/.test(sessionId)) {
      return null;
    }

    const res = await pool.query<{
      id: string;
      email: string;
      role: UserRole;
      expires_at: Date;
    }>(
      `SELECT u.id, u.email, u.role, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.session_id = $1`,
      [sessionId]
    );

    if (res.rows.length === 0) {
      return null;
    }

    const row = res.rows[0];
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      await pool.query('DELETE FROM sessions WHERE session_id = $1', [sessionId]);
      return null;
    }

    return {
      id: row.id,
      email: row.email,
      role: row.role,
    };
  }

  static async logout(sessionId: string, userId: string): Promise<void> {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('DELETE FROM sessions WHERE session_id = $1', [sessionId]);
      await AuditLogger.log(
        {
          actorId: userId,
          action: 'USER_LOGOUT',
          details: {},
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
  }
}
