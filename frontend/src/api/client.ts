export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public code?: string
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

type ForbiddenHandler = (err: ApiError) => void;
let onForbiddenHandler: ForbiddenHandler | null = null;

export function registerForbiddenHandler(handler: ForbiddenHandler | null) {
  onForbiddenHandler = handler;
}

export async function apiFetch<T>(
  url: string,
  options: RequestInit = {},
  opts?: { suppressForbiddenRedirect?: boolean }
): Promise<T> {
  const res = await fetch(url, {
    ...options,
    credentials: 'include',
    headers: {
      ...(options.body instanceof FormData
        ? {}
        : { 'Content-Type': 'application/json' }),
      ...(options.headers || {}),
    },
  });

  if (!res.ok) {
    let payload: { error?: string; code?: string } = {};
    try {
      payload = await res.json();
    } catch {
      // non-json error body
    }
    const err = new ApiError(
      res.status,
      payload.error || `Request failed with status ${res.status}`,
      payload.code
    );
    if (res.status === 403 && !opts?.suppressForbiddenRedirect && onForbiddenHandler) {
      onForbiddenHandler(err);
    }
    throw err;
  }

  return res.json() as Promise<T>;
}
