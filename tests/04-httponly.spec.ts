import { expect, test } from '@playwright/test';
import { startHarness } from '../src/harness';
import { fetchMe, loginAs } from './helpers';

test.describe('実験 4: HttpOnly 属性の効果と限界', () => {
  test('脆弱: HttpOnly なしだと document.cookie からセッション ID を読み取れる', async ({
    page,
  }) => {
    const harness = await startHarness({
      secure: true,
      httpOnly: false,
      sameSite: 'Lax',
    });

    try {
      const { sid } = await loginAs(page, harness);

      const docCookie = await page.evaluate(() => document.cookie);
      expect(docCookie).toContain(`sid=${sid}`);
    } finally {
      await harness.close();
    }
  });

  test('防御と限界: HttpOnly で document.cookie からは隠せるが同一オリジンからの fetch は通る', async ({
    page,
  }) => {
    const harness = await startHarness({
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
    });

    try {
      const { sid } = await loginAs(page, harness);

      // document.cookie からは読み取れない（Cookie 窃取は防げる）
      const docCookie = await page.evaluate(() => document.cookie);
      expect(docCookie).not.toContain(sid);

      // ただし XSS で同一オリジン上のスクリプトが動くと Cookie が自動付与されて送金できる
      const status = await page.evaluate(async () => {
        const res = await fetch('/transfer', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ amount: 200 }),
        });
        return res.status;
      });
      expect(status).toBe(200);

      const me = await fetchMe(page, harness);
      expect(me.balance).toBe(800);
    } finally {
      await harness.close();
    }
  });
});
