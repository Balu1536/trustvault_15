import type { Request, Response, NextFunction } from 'express';
import { config } from '../config.js';
import { AuthService, type AuthUser } from '../services/AuthService.js';

declare global {
  namespace Express {
    interface Request {
      user?: AuthUser;
      sessionId?: string;
    }
  }
}

export async function requireAuth(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const sessionId = req.cookies?.[config.sessionCookieName];
    if (!sessionId || typeof sessionId !== 'string') {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const user = await AuthService.validateSession(sessionId);
    if (!user) {
      res.status(401).json({ error: 'Invalid or expired session' });
      return;
    }

    req.user = user;
    req.sessionId = sessionId;
    next();
  } catch (err) {
    next(err);
  }
}
