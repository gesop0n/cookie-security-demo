import { expect, test } from '@playwright/test';
import { CdpCookieRecorder } from '../src/cdp-recorder';
import { startHarness } from '../src/harness';
import { fetchMe, loginAs } from './helpers';

test.describe('実験 2: Domain 上書き（Cookie Tossing）と __Host- プレフィックス', () => {
  test('脆弱 A: Domain=example.test 共有＋再生成なしだと兄弟サブドメインからセッション固定化できる', async ({
    page,
  }) => {
    const harness = await startHarness({
      cookieName: 'sid',
      domain: 'example.test',
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      regenerateSessionOnLogin: false,
    });

    try {
      const fixedSid = 'attacker-fixed-sid';

      // 1. 侵害された兄弟サブドメインが Domain=example.test で Cookie を注入する
      await page.goto(
        `${harness.subHttpsUrl}/toss?name=sid&value=${fixedSid}&domain=example.test&path=/&secure=true`,
      );

      // 2. 被害者が app.example.test でログインすると、注入済み sid がそのまま採用される
      const loginResult = await loginAs(page, harness, 'alice');
      expect(loginResult.sid).toBe(fixedSid);

      // 3. 攻撃者が既知の fixedSid で被害者のセッションを参照できる
      expect(harness.sessions.get(fixedSid)?.user).toBe('alice');
    } finally {
      await harness.close();
    }
  });

  test('脆弱 B: host-only Cookie でも兄弟サブドメインが長い Path で同名 Cookie を注入すると先頭に並ぶ', async ({
    page,
  }) => {
    const harness = await startHarness({
      cookieName: 'sid',
      domain: undefined,
      path: '/',
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
    });

    try {
      // 攻撃者のセッションをサーバー側に作成しておく
      const attackerSid = 'attacker-session-id';
      harness.sessions.set(attackerSid, {
        sid: attackerSid,
        user: 'mallory',
        balance: 1000,
        csrfToken: 'mallory-csrf',
      });

      // 1. 被害者が app.example.test（host-only, Path=/）でログインする
      const { sid: victimSid } = await loginAs(page, harness, 'alice');

      // 2. 兄弟サブドメインが Domain=example.test; Path=/transfer で同名 Cookie を注入する
      await page.goto(
        `${harness.subHttpsUrl}/toss?name=sid&value=${attackerSid}&domain=example.test&path=/transfer&secure=true`,
      );

      // 3. 被害者が /transfer へ送金リクエストを送る
      await page.goto(`${harness.appHttpsUrl}/`);
      const res = await page.evaluate(async () => {
        const r = await fetch('/transfer', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ amount: 100 }),
        });
        return r.json() as Promise<{ user: string; balance: number }>;
      });

      // RFC 6265 Section 5.4 に従い Path=/transfer の Cookie が先頭に並ぶため、
      // 先頭値を読むサーバーは攻撃者（mallory）のセッションを採用してしまう
      expect(harness.observedTransferCookies[0]).toBe(`sid=${attackerSid}; sid=${victimSid}`);
      expect(res.user).toBe('mallory');
    } finally {
      await harness.close();
    }
  });

  test('防御: __Host- プレフィックス＋ログイン時再生成で兄弟サブドメインからの注入を拒否できる', async ({
    page,
  }) => {
    const harness = await startHarness({
      cookieName: '__Host-sid',
      domain: undefined,
      path: '/',
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      regenerateSessionOnLogin: true,
    });
    const cdp = await CdpCookieRecorder.attach(page);

    try {
      const attackerSid = 'attacker-host-sid';
      harness.sessions.set(attackerSid, {
        sid: attackerSid,
        user: 'mallory',
        balance: 1000,
        csrfToken: 'mallory-csrf',
      });

      // 1. 兄弟サブドメインが Domain 付き / Path=/transfer 付きで __Host-sid 注入を試みるが、
      //    __Host- 要件（Domain なし・Path=/・Secure）違反のため Chrome が拒否する
      await page.goto(
        `${harness.subHttpsUrl}/toss?name=__Host-sid&value=${attackerSid}&domain=example.test&path=/&secure=true`,
      );
      await page.goto(
        `${harness.subHttpsUrl}/toss?name=__Host-sid&value=${attackerSid}&domain=example.test&path=/transfer&secure=true`,
      );

      await expect
        .poll(() =>
          cdp
            .events()
            .filter((e) => e.url.includes('/toss'))
            .map((e) => e.blockedSetCookies[0]?.blockedReasons ?? []),
        )
        .toEqual([
          expect.arrayContaining(['InvalidPrefix']),
          expect.arrayContaining(['InvalidPrefix']),
        ]);

      // 2. 被害者がログインし、送金しても攻撃者の Cookie は一切混入しない
      const { sid: victimSid } = await loginAs(page, harness, 'alice');
      expect(victimSid).not.toBe(attackerSid);

      await page.goto(`${harness.appHttpsUrl}/`);
      const res = await page.evaluate(async () => {
        const r = await fetch('/transfer', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ amount: 100 }),
        });
        return r.json() as Promise<{ user: string; balance: number }>;
      });

      expect(harness.observedTransferCookies[0]).toBe(`__Host-sid=${victimSid}`);
      expect(res.user).toBe('alice');
      expect(res.balance).toBe(900);

      const me = await fetchMe(page, harness);
      expect(me.sid).toBe(victimSid);
    } finally {
      await cdp.detach();
      await harness.close();
    }
  });
});
