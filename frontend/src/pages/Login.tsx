import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, Lock } from 'lucide-react';
import { apiFetch, ApiError } from '../api/client';

export interface AuthUser {
  id: string;
  email: string;
  role: 'USER' | 'ADMIN';
}

const OAUTH_ERRORS: Record<string, string> = {
  google_not_configured:
    'Google Sign-In is not configured yet. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in backend/.env.',
  google_oauth_failed: 'Google Sign-In failed. Please try again.',
  google_email_unverified:
    'Your Google account email must be verified to sign in.',
};

export const Login: React.FC<{
  onAuthenticated: (user: AuthUser) => void;
}> = ({ onAuthenticated }) => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const oauthErr = params.get('error');
    if (oauthErr && OAUTH_ERRORS[oauthErr]) {
      setError(OAUTH_ERRORS[oauthErr]);
    }
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (mode === 'register') {
        await apiFetch<{ user: AuthUser }>('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({ email, password }),
        });
      }
      const data = await apiFetch<{ user: AuthUser }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      onAuthenticated(data.user);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Unable to sign in');
      }
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleSignIn = () => {
    window.location.href = '/api/auth/google';
  };

  return (
    <div className="min-h-screen bg-white flex flex-col items-center justify-center px-4">
      <div className="w-full max-w-[380px] border border-[#E5E7EB] rounded-lg bg-white p-8">
        <div className="flex items-center gap-2 mb-6">
          <div className="w-7 h-7 rounded bg-[#111827] flex items-center justify-center">
            <Lock className="w-3.5 h-3.5 text-white" />
          </div>
          <span className="text-[15px] font-semibold tracking-[-0.01em] text-[#111827]">
            TrustVault
          </span>
        </div>

        <h1 className="text-[20px] font-semibold tracking-[-0.015em] text-[#111827] mb-1">
          {mode === 'login' ? 'Sign in to TrustVault' : 'Create your account'}
        </h1>
        <p className="text-[13px] text-[#6B7280] mb-6">
          Enter your credentials to access your secure documents
        </p>

        {error && (
          <div className="mb-4 px-3 py-2 rounded border border-[#FECACA] bg-[#FEF2F2] text-[13px] text-[#B91C1C]">
            {error}
          </div>
        )}

        <button
          type="button"
          onClick={handleGoogleSignIn}
          className="w-full h-10 px-3 rounded-md border border-[#E5E7EB] bg-white hover:bg-[#F9FAFB] text-[13px] font-medium text-[#111827] flex items-center justify-center gap-2.5 transition-colors"
        >
          <svg className="w-4 h-4" viewBox="0 0 24 24" aria-hidden="true">
            <path
              fill="#4285F4"
              d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
            />
            <path
              fill="#34A853"
              d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
            />
            <path
              fill="#FBBC05"
              d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
            />
            <path
              fill="#EA4335"
              d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
            />
          </svg>
          Continue with Google
        </button>

        <div className="my-5 flex items-center gap-3">
          <div className="h-px flex-1 bg-[#E5E7EB]" />
          <span className="text-[12px] text-[#9CA3AF]">or</span>
          <div className="h-px flex-1 bg-[#E5E7EB]" />
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="email"
              className="block text-[13px] font-medium text-[#374151] mb-1.5"
            >
              Work email
            </label>
            <input
              id="email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@company.com"
              className="w-full h-10 px-3 text-[14px] border border-[#E5E7EB] rounded-md focus:outline-none focus:border-[#111827]"
            />
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label
                htmlFor="password"
                className="block text-[13px] font-medium text-[#374151]"
              >
                Password
              </label>
              {mode === 'login' && (
                <span className="text-[12px] text-[#6B7280]">
                  Managed by server session
                </span>
              )}
            </div>
            <div className="relative">
              <input
                id="password"
                type={showPassword ? 'text' : 'password'}
                required
                minLength={mode === 'register' ? 12 : 1}
                autoComplete={
                  mode === 'login' ? 'current-password' : 'new-password'
                }
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={
                  mode === 'register' ? 'Minimum 12 characters' : '••••••••••••'
                }
                className="w-full h-10 pl-3 pr-10 text-[14px] border border-[#E5E7EB] rounded-md focus:outline-none focus:border-[#111827]"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-[#6B7280] hover:text-[#111827]"
              >
                {showPassword ? (
                  <EyeOff className="w-4 h-4" />
                ) : (
                  <Eye className="w-4 h-4" />
                )}
              </button>
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full h-10 rounded-md bg-[#111827] text-white text-[14px] font-medium hover:bg-[#1F2937] disabled:opacity-50 transition-colors"
          >
            {loading
              ? 'Authenticating…'
              : mode === 'login'
                ? 'Sign in'
                : 'Create account'}
          </button>
        </form>

        <div className="mt-5 pt-4 border-t border-[#E5E7EB] flex items-center justify-between text-[12px] text-[#6B7280]">
          <span>
            {mode === 'login'
              ? 'Need an account?'
              : 'Already have an account?'}
          </span>
          <button
            type="button"
            onClick={() => {
              setMode(mode === 'login' ? 'register' : 'login');
              setError(null);
            }}
            className="font-medium text-[#111827] hover:underline"
          >
            {mode === 'login' ? 'Register' : 'Sign in'}
          </button>
        </div>
      </div>

      <p className="mt-6 text-[12px] text-[#9CA3AF]">
        Server-enforced authorization • HttpOnly session cookies
      </p>
    </div>
  );
};
