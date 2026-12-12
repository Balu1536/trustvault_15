import type { Request, Response, NextFunction } from 'express';
import multer from 'multer';
import { ZodError } from 'zod';
import { AppError } from '../services/AuthService.js';

export function errorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction
): void {
  if (err instanceof AppError) {
    res.status(err.statusCode).json({
      error: err.message,
      ...(err.code ? { code: err.code } : {}),
    });
    return;
  }

  if (err instanceof ZodError) {
    res.status(400).json({
      error: 'Validation failed',
      details: err.errors.map((e) => ({
        path: e.path.join('.'),
        message: e.message,
      })),
    });
    return;
  }

  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      res.status(413).json({ error: 'File exceeds maximum allowed size' });
      return;
    }
    res.status(400).json({ error: err.message });
    return;
  }

  // Database connectivity / pool exhaustion -> fail closed 503
  const pgCode = (err as { code?: string })?.code;
  if (
    pgCode === 'ECONNREFUSED' ||
    pgCode === '57P01' ||
    pgCode === '57P02' ||
    pgCode === '57P03'
  ) {
    res.status(503).json({ error: 'Service temporarily unavailable' });
    return;
  }

  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error' });
}
