import { expect, test } from '@playwright/test';
import { CdpCookieRecorder } from '../src/cdp-recorder';
import { startHarness } from '../src/harness';
import { fetchMe, loginAs } from './helpers';

test.describe('実験 1: Secure 属性漏れと非 HTTPS からの上書き', () => {
  test('脆弱: Secure なし Cookie は HttpOnly / SameSite=Lax でも平文 HTTP 遷移で漏えいする', async ({
    page,
  }) => {
    const harness = await startHarness({
      secure: false,
      httpOnly: true,
      sameSite: 'Lax',
    });

    try {
      const { sid } = await loginAs(page, harness);

      // 能動的攻撃者が HTTP リクエストを http://app.example.test へリダイレクトした状況を模擬
      // （RFC 6265bis Section 8.3）
      await page.goto(`${harness.appHttpUrl}/pixel`);

      expect(harness.observedHttpRequests).toHaveLength(1);
      expect(harness.observedHttpRequests[0]?.cookieHeader).toContain(`sid=${sid}`);
    } finally {
      await harness.close();
    }
  });

  test('防御: Secure 付き Cookie は平文 HTTP 遷移でも送信されない', async ({ page }) => {
    const harness = await startHarness({
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
    });
    const cdp = await CdpCookieRecorder.attach(page);

    try {
      await loginAs(page, harness);

      await page.goto(`${harness.appHttpUrl}/pixel`);

      expect(harness.observedHttpRequests).toHaveLength(1);
      expect(harness.observedHttpRequests[0]?.cookieHeader).toBeUndefined();

      await expect
        .poll(
          () =>
            cdp.events().find((e) => e.url.includes('/pixel'))?.associatedCookies[0]
              ?.blockedReasons,
        )
        .toContain('SecureOnly');
    } finally {
      await cdp.detach();
      await harness.close();
    }
  });

  test('防御: RFC 6265bis 準拠ブラウザは非 HTTPS オリジンによる Secure Cookie の上書きを拒否する', async ({
    page,
  }) => {
    const harness = await startHarness({
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
    });
    const cdp = await CdpCookieRecorder.attach(page);

    try {
      const { sid } = await loginAs(page, harness);

      // 平文 HTTP 側から Secure なし / Secure ありの両方で同名 Cookie の上書きを試みる
      await page.goto(`${harness.appHttpUrl}/overwrite?value=injected-plain&secure=false`);
      await page.goto(`${harness.appHttpUrl}/overwrite?value=injected-secure&secure=true`);

      await expect
        .poll(() =>
          cdp
            .events()
            .filter((e) => e.url.includes('/overwrite'))
            .map((e) => e.blockedSetCookies[0]?.blockedReasons ?? []),
        )
        .toEqual([
          expect.arrayContaining(['OverwriteSecure']),
          expect.arrayContaining(['OverwriteSecure']),
        ]);

      // 元の HTTPS セッションが上書きされずに維持されている
      const me = await fetchMe(page, harness);
      expect(me.sid).toBe(sid);
      expect(me.user).toBe('alice');
    } finally {
      await cdp.detach();
      await harness.close();
    }
  });
});
