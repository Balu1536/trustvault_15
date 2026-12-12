import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { AuthService } from '../services/AuthService.js';
import { requireAuth } from '../middleware/auth.js';
import { config } from '../config.js';

export const authRouter = Router();

const registerSchema = z.object({
  email: z.string().email().max(320),
  password: z.string().min(12, 'Password must be at least 12 characters').max(128),
});

const loginSchema = z.object({
  email: z.string().email().max(320),
  password: z.string().min(1).max(128),
});

authRouter.post('/register', async (req, res, next) => {
  try {
    const { email, password } = registerSchema.parse(req.body);
    const user = await AuthService.register(email, password, 'USER');
    res.status(201).json({ user });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/login', async (req, res, next) => {
  try {
    const { email, password } = loginSchema.parse(req.body);
    const ipAddress = req.ip || req.socket.remoteAddress || 'unknown';
    const { user, sessionId, expiresAt } = await AuthService.login(
      email,
      password,
      ipAddress
    );

    res.cookie(config.sessionCookieName, sessionId, {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: 'strict',
      expires: expiresAt,
      path: '/',
    });

    res.status(200).json({ user });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/logout', requireAuth, async (req, res, next) => {
  try {
    await AuthService.logout(req.sessionId!, req.user!.id);
    res.clearCookie(config.sessionCookieName, {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: 'strict',
      path: '/',
    });
    res.status(200).json({ message: 'Logged out' });
  } catch (err) {
    next(err);
  }
});

authRouter.get('/me', requireAuth, (req, res) => {
  res.status(200).json({ user: req.user });
});

authRouter.get('/providers', (_req, res) => {
  res.status(200).json({
    googleEnabled: Boolean(config.googleClientId && config.googleClientSecret),
  });
});

authRouter.get('/google', (_req, res) => {
  if (!config.googleClientId || !config.googleClientSecret) {
    res.redirect(`${config.frontendUrl}/login?error=google_not_configured`);
    return;
  }

  const state = crypto.randomBytes(24).toString('hex');
  res.cookie('tv_oauth_state', state, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'lax',
    maxAge: 10 * 60 * 1000,
    path: '/api/auth/google',
  });

  const params = new URLSearchParams({
    client_id: config.googleClientId,
    redirect_uri: config.googleRedirectUri,
    response_type: 'code',
    scope: 'openid email profile',
    state,
    prompt: 'select_account',
  });

  res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

authRouter.get('/google/callback', async (req, res) => {
  try {
    if (!config.googleClientId || !config.googleClientSecret) {
      res.redirect(`${config.frontendUrl}/login?error=google_not_configured`);
      return;
    }

    const code = typeof req.query.code === 'string' ? req.query.code : '';
    const state = typeof req.query.state === 'string' ? req.query.state : '';
    const cookieState = req.cookies?.tv_oauth_state;

    res.clearCookie('tv_oauth_state', {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: 'lax',
      path: '/api/auth/google',
    });

    if (!code || !state || !cookieState || state !== cookieState) {
      res.redirect(`${config.frontendUrl}/login?error=google_oauth_failed`);
      return;
    }

    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: config.googleClientId,
        client_secret: config.googleClientSecret,
        redirect_uri: config.googleRedirectUri,
        grant_type: 'authorization_code',
      }),
    });

    if (!tokenRes.ok) {
      res.redirect(`${config.frontendUrl}/login?error=google_oauth_failed`);
      return;
    }

    const tokenData = (await tokenRes.json()) as { access_token?: string };
    if (!tokenData.access_token) {
      res.redirect(`${config.frontendUrl}/login?error=google_oauth_failed`);
      return;
    }

    const userInfoRes = await fetch(
      'https://openidconnect.googleapis.com/v1/userinfo',
      {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      }
    );

    if (!userInfoRes.ok) {
      res.redirect(`${config.frontendUrl}/login?error=google_oauth_failed`);
      return;
    }

    const profile = (await userInfoRes.json()) as {
      sub?: string;
      email?: string;
      email_verified?: boolean;
    };

    if (!profile.sub || !profile.email || !profile.email_verified) {
      res.redirect(`${config.frontendUrl}/login?error=google_email_unverified`);
      return;
    }

    const ipAddress = req.ip || req.socket.remoteAddress || 'unknown';
    const { sessionId, expiresAt } = await AuthService.loginOrRegisterWithGoogle(
      profile.email,
      profile.sub,
      ipAddress
    );

    res.cookie(config.sessionCookieName, sessionId, {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: 'strict',
      expires: expiresAt,
      path: '/',
    });

    res.redirect(`${config.frontendUrl}/documents`);
  } catch {
    res.redirect(`${config.frontendUrl}/login?error=google_oauth_failed`);
  }
});
