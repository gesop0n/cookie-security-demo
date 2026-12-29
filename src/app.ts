import crypto from 'node:crypto';
import { Hono } from 'hono';

export type AppConfig = {
  cookieName?: string;
  secure?: boolean;
  httpOnly?: boolean;
  domain?: string;
  path?: string;
  sameSite?: 'Strict' | 'Lax' | 'None';
  allowGetTransfer?: boolean;
  checkCsrfToken?: boolean;
  regenerateSessionOnLogin?: boolean;
};

export type Session = {
  sid: string;
  user: string;
  balance: number;
  csrfToken: string;
};

export type ObservedHttpRequest = {
  path: string;
  cookieHeader: string | undefined;
};

// 生の Cookie ヘッダーから指定名の最初の値を取得する。
// RFC 6265 Section 5.4 では長い Path を持つ Cookie が先頭に並ぶため、
// 先頭一致を読むサーバー実装（Go の r.Cookie 等）の挙動をそのまま再現できる。
export function readFirstCookie(
  cookieHeader: string | undefined,
  name: string,
): string | undefined {
  if (!cookieHeader) return undefined;
  for (const part of cookieHeader.split(';')) {
    const [rawName, ...rest] = part.trim().split('=');
    if (rawName === name) {
      return rest.join('=');
    }
  }
  return undefined;
}

export function buildSetCookie(name: string, value: string, config: AppConfig): string {
  const parts = [`${name}=${value}`, `Path=${config.path ?? '/'}`];
  if (config.domain) parts.push(`Domain=${config.domain}`);
  if (config.secure) parts.push('Secure');
  if (config.httpOnly) parts.push('HttpOnly');
  if (config.sameSite) parts.push(`SameSite=${config.sameSite}`);
  return parts.join('; ');
}

export function createTargetApp(config: AppConfig = {}) {
  const cookieName = config.cookieName ?? 'sid';
  const regenerate = config.regenerateSessionOnLogin ?? true;
  const sessions = new Map<string, Session>();
  const observedHttpRequests: ObservedHttpRequest[] = [];
  const observedTransferCookies: Array<string | undefined> = [];

  const app = new Hono();

  app.get('/', (c) => {
    return c.html('<!doctype html><html><body><h1>app.example.test</h1></body></html>');
  });

  app.post('/login', async (c) => {
    const body = await c.req.json<{ user?: string }>().catch(() => ({ user: undefined }));
    const user = body.user ?? 'alice';

    const existingSid = readFirstCookie(c.req.header('cookie'), cookieName);
    const sid = !regenerate && existingSid ? existingSid : crypto.randomBytes(16).toString('hex');
    const csrfToken = crypto.randomBytes(16).toString('hex');

    sessions.set(sid, { sid, user, balance: 1000, csrfToken });
    c.header('Set-Cookie', buildSetCookie(cookieName, sid, config));
    return c.json({ ok: true, user, sid, csrfToken });
  });

  app.get('/me', (c) => {
    const sid = readFirstCookie(c.req.header('cookie'), cookieName);
    const session = sid ? sessions.get(sid) : undefined;
    if (!session) {
      return c.json({ error: 'unauthorized' }, 401);
    }
    return c.json(session);
  });

  app.post('/transfer', async (c) => {
    const rawCookie = c.req.header('cookie');
    observedTransferCookies.push(rawCookie);

    const sid = readFirstCookie(rawCookie, cookieName);
    const session = sid ? sessions.get(sid) : undefined;
    if (!session) {
      return c.json({ error: 'unauthorized' }, 401);
    }

    let amount = 100;
    let csrfToken = c.req.header('x-csrf-token');

    const contentType = c.req.header('content-type') ?? '';
    if (contentType.includes('application/json')) {
      const body = await c.req
        .json<{ amount?: number; csrfToken?: string }>()
        .catch(() => ({ amount: undefined, csrfToken: undefined }));
      if (typeof body.amount === 'number') amount = body.amount;
      if (body.csrfToken) csrfToken = body.csrfToken;
    } else if (
      contentType.includes('application/x-www-form-urlencoded') ||
      contentType.includes('multipart/form-data')
    ) {
      const form = await c.req.parseBody();
      if (typeof form.amount === 'string' && form.amount !== '') {
        amount = Number(form.amount);
      }
      if (typeof form.csrfToken === 'string') {
        csrfToken = form.csrfToken;
      }
    }

    if (config.checkCsrfToken && csrfToken !== session.csrfToken) {
      return c.json({ error: 'invalid csrf token' }, 403);
    }

    session.balance -= amount;
    return c.json({ ok: true, user: session.user, balance: session.balance });
  });

  app.get('/transfer', (c) => {
    if (!config.allowGetTransfer) {
      return c.json({ error: 'method not allowed' }, 405);
    }

    const rawCookie = c.req.header('cookie');
    observedTransferCookies.push(rawCookie);

    const sid = readFirstCookie(rawCookie, cookieName);
    const session = sid ? sessions.get(sid) : undefined;
    if (!session) {
      return c.json({ error: 'unauthorized' }, 401);
    }

    const amount = Number(c.req.query('amount') ?? '100');
    session.balance -= amount;
    return c.json({ ok: true, user: session.user, balance: session.balance });
  });

  // 平文 HTTP 到達時の Cookie 漏えいを記録する観測用エンドポイント
  app.get('/pixel', (c) => {
    observedHttpRequests.push({
      path: c.req.path,
      cookieHeader: c.req.header('cookie'),
    });
    return c.text('ok', 200);
  });

  // 非 HTTPS からの Cookie 上書きを試みる観測用エンドポイント（RFC 6265bis Section 5.7）
  app.get('/overwrite', (c) => {
    const value = c.req.query('value') ?? 'overwritten-by-http';
    const withSecure = c.req.query('secure') === 'true';
    const parts = [`${cookieName}=${value}`, 'Path=/'];
    if (withSecure) parts.push('Secure');
    c.header('Set-Cookie', parts.join('; '));
    return c.html('<!doctype html><html><body>overwrite attempted</body></html>');
  });

  return {
    app,
    sessions,
    observedHttpRequests,
    observedTransferCookies,
  };
}
