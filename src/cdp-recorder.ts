import type { CDPSession, Page } from '@playwright/test';

export type SentOrBlockedCookie = {
  name: string;
  value: string;
  domain: string;
  path: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite?: string;
  blockedReasons: string[];
};

export type BlockedSetCookie = {
  cookieLine: string;
  blockedReasons: string[];
};

export type CookieNetworkEvent = {
  requestId: string;
  method: string;
  url: string;
  statusCode?: number;
  requestCookieHeader?: string;
  associatedCookies: SentOrBlockedCookie[];
  responseSetCookies: string[];
  blockedSetCookies: BlockedSetCookie[];
};

type RawRequestWillBeSent = {
  requestId: string;
  request: {
    url: string;
    method: string;
  };
};

type RawRequestWillBeSentExtraInfo = {
  requestId: string;
  headers: Record<string, string>;
  associatedCookies: Array<{
    blockedReasons: string[];
    cookie: {
      name: string;
      value: string;
      domain: string;
      path: string;
      secure: boolean;
      httpOnly: boolean;
      sameSite?: string;
    };
  }>;
};

type RawResponseReceivedExtraInfo = {
  requestId: string;
  statusCode: number;
  headers: Record<string, string>;
  blockedCookies: Array<{
    blockedReasons: string[];
    cookieLine: string;
  }>;
};

function getHeaderCaseInsensitive(
  headers: Record<string, string>,
  targetName: string,
): string | undefined {
  const lower = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

function isDemoUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.pathname === '/favicon.ico') return false;
    return u.hostname.endsWith('.example.test') || u.hostname === 'evil.test';
  } catch {
    return false;
  }
}

export class CdpCookieRecorder {
  private readonly session: CDPSession;
  private readonly byRequestId = new Map<string, CookieNetworkEvent>();
  private readonly order: string[] = [];

  private constructor(session: CDPSession) {
    this.session = session;
  }

  static async attach(page: Page): Promise<CdpCookieRecorder> {
    const session = await page.context().newCDPSession(page);
    await session.send('Network.enable');

    const recorder = new CdpCookieRecorder(session);

    session.on('Network.requestWillBeSent', (raw) => {
      const ev = raw as RawRequestWillBeSent;
      if (!isDemoUrl(ev.request.url)) return;

      const existing = recorder.byRequestId.get(ev.requestId);
      if (existing) {
        existing.method = ev.request.method;
        existing.url = ev.request.url;
        return;
      }

      recorder.byRequestId.set(ev.requestId, {
        requestId: ev.requestId,
        method: ev.request.method,
        url: ev.request.url,
        associatedCookies: [],
        responseSetCookies: [],
        blockedSetCookies: [],
      });
      recorder.order.push(ev.requestId);
    });

    session.on('Network.requestWillBeSentExtraInfo', (raw) => {
      const ev = raw as RawRequestWillBeSentExtraInfo;
      const entry = recorder.ensureEntry(ev.requestId);
      entry.requestCookieHeader = getHeaderCaseInsensitive(ev.headers, 'cookie');
      entry.associatedCookies = ev.associatedCookies.map((item) => ({
        name: item.cookie.name,
        value: item.cookie.value,
        domain: item.cookie.domain,
        path: item.cookie.path,
        secure: item.cookie.secure,
        httpOnly: item.cookie.httpOnly,
        sameSite: item.cookie.sameSite,
        blockedReasons: [...item.blockedReasons],
      }));
    });

    session.on('Network.responseReceivedExtraInfo', (raw) => {
      const ev = raw as RawResponseReceivedExtraInfo;
      const entry = recorder.ensureEntry(ev.requestId);
      entry.statusCode = ev.statusCode;

      const rawSetCookie = getHeaderCaseInsensitive(ev.headers, 'set-cookie');
      if (rawSetCookie) {
        entry.responseSetCookies = rawSetCookie
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean);
      }

      entry.blockedSetCookies = ev.blockedCookies.map((item) => ({
        cookieLine: item.cookieLine,
        blockedReasons: [...item.blockedReasons],
      }));
    });

    return recorder;
  }

  private ensureEntry(requestId: string): CookieNetworkEvent {
    let entry = this.byRequestId.get(requestId);
    if (!entry) {
      entry = {
        requestId,
        method: '',
        url: '',
        associatedCookies: [],
        responseSetCookies: [],
        blockedSetCookies: [],
      };
      this.byRequestId.set(requestId, entry);
      this.order.push(requestId);
    }
    return entry;
  }

  events(): CookieNetworkEvent[] {
    return this.order
      .map((id) => this.byRequestId.get(id))
      .filter((e): e is CookieNetworkEvent => Boolean(e?.url && isDemoUrl(e.url)));
  }

  clear(): void {
    this.byRequestId.clear();
    this.order.length = 0;
  }

  async detach(): Promise<void> {
    await this.session.detach().catch(() => {});
  }
}
