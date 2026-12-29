import { expect, test } from '@playwright/test';
import { CdpCookieRecorder } from '../src/cdp-recorder';
import { startHarness } from '../src/harness';
import { fetchMe, loginAs } from './helpers';

test.describe('実験 3: SameSite=Lax の限界と多層防御（CSRF トークン）', () => {
  test('前提: SameSite=Lax は外部サイトからの POST フォームとサブリソース POST を遮断する', async ({
    page,
  }) => {
    const harness = await startHarness({
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      checkCsrfToken: false,
    });
    const cdp = await CdpCookieRecorder.attach(page);

    try {
      await loginAs(page, harness);

      // 1. 外部サイト（evil.test）からのクロスサイト POST フォーム
      await page.goto(`${harness.evilHttpsUrl}/csrf-post?amount=200`);
      await Promise.all([page.waitForURL(/\/transfer/), page.click('button[type="submit"]')]);

      // 2. 外部サイトからのサブリソース fetch POST
      await page.goto(`${harness.evilHttpsUrl}/csrf-subresource-post?amount=200`);
      await page.click('#fire');
      await expect(page.locator('body')).toHaveAttribute('data-done', 'true');

      // CDP 上で SameSiteLax によるブロックが記録されている
      await expect
        .poll(() =>
          cdp
            .events()
            .filter((e) => e.url.includes('/transfer'))
            .map((ev) =>
              ev.associatedCookies
                .flatMap((c) => c.blockedReasons)
                .some((r) => r.includes('SameSiteLax')),
            ),
        )
        .toEqual([true, true]);

      // いずれも Cookie が送信されないため残高は 1000 のまま
      const me = await fetchMe(page, harness);
      expect(me.balance).toBe(1000);
    } finally {
      await cdp.detach();
      await harness.close();
    }
  });

  test('限界 A: GET で状態変更すると外部サイトからのトップレベル遷移で SameSite=Lax を突破される', async ({
    page,
  }) => {
    const harness = await startHarness({
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      allowGetTransfer: true,
    });

    try {
      await loginAs(page, harness);

      await page.goto(`${harness.evilHttpsUrl}/csrf-get?amount=300`);
      await Promise.all([page.waitForURL(/\/transfer/), page.click('#attack-link')]);

      const me = await fetchMe(page, harness);
      expect(me.balance).toBe(700);
    } finally {
      await harness.close();
    }
  });

  test('限界 B: 兄弟サブドメイン（sub.example.test）は同一サイト扱いとなり SameSite=Strict でも POST が通る', async ({
    page,
  }) => {
    const harness = await startHarness({
      secure: true,
      httpOnly: true,
      sameSite: 'Strict',
      checkCsrfToken: false,
    });

    try {
      await loginAs(page, harness);

      // sub.example.test と app.example.test は登録可能ドメイン example.test が同じ（same-site）
      await page.goto(`${harness.subHttpsUrl}/same-site-post?amount=250`);
      await Promise.all([page.waitForURL(/\/transfer/), page.click('button[type="submit"]')]);

      const me = await fetchMe(page, harness);
      expect(me.balance).toBe(750);
    } finally {
      await harness.close();
    }
  });

  test('限界 C: SameSite 未指定 Cookie は作成から 2 分以内のクロスサイト POST で送信される（Lax-allowing-unsafe）', async ({
    page,
  }) => {
    const harness = await startHarness({
      secure: true,
      httpOnly: true,
      sameSite: undefined,
      checkCsrfToken: false,
    });

    try {
      await loginAs(page, harness);

      // RFC 6265bis Section 5.6.7.2 の 2 分例外により、未指定 Cookie は直後のクロスサイト POST に付与される
      await page.goto(`${harness.evilHttpsUrl}/csrf-post?amount=150`);
      await Promise.all([page.waitForURL(/\/transfer/), page.click('button[type="submit"]')]);

      const me = await fetchMe(page, harness);
      expect(me.balance).toBe(850);
    } finally {
      await harness.close();
    }
  });

  test('防御: GET 状態変更の禁止＋SameSite=Lax 明示＋CSRF トークン検証で限界 A〜C をすべて防げる', async ({
    page,
  }) => {
    const harness = await startHarness({
      cookieName: '__Host-sid',
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      allowGetTransfer: false,
      checkCsrfToken: true,
    });

    try {
      const { csrfToken } = await loginAs(page, harness);

      // 限界 A の攻撃（GET 遷移）→ 405 で拒否
      await page.goto(`${harness.evilHttpsUrl}/csrf-get?amount=100`);
      const [getResp] = await Promise.all([
        page.waitForResponse((r) => r.url().includes('/transfer')),
        page.click('#attack-link'),
      ]);
      expect(getResp.status()).toBe(405);

      // 限界 B の攻撃（兄弟サブドメインからの POST）→ CSRF トークン不足で 403
      await page.goto(`${harness.subHttpsUrl}/same-site-post?amount=100`);
      const [subResp] = await Promise.all([
        page.waitForResponse((r) => r.url().includes('/transfer')),
        page.click('button[type="submit"]'),
      ]);
      expect(subResp.status()).toBe(403);

      // 限界 C の攻撃（外部サイトからの POST）→ SameSite=Lax で Cookie 自体が送信されず 401
      await page.goto(`${harness.evilHttpsUrl}/csrf-post?amount=100`);
      const [evilResp] = await Promise.all([
        page.waitForResponse((r) => r.url().includes('/transfer')),
        page.click('button[type="submit"]'),
      ]);
      expect(evilResp.status()).toBe(401);

      // どの攻撃でも残高は減っていない
      expect((await fetchMe(page, harness)).balance).toBe(1000);

      // 正しい CSRF トークン付きの正規送金だけは成功する
      await page.goto(`${harness.appHttpsUrl}/`);
      const okStatus = await page.evaluate(async (token) => {
        const res = await fetch('/transfer', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-csrf-token': token,
          },
          body: JSON.stringify({ amount: 100 }),
        });
        return res.status;
      }, csrfToken);
      expect(okStatus).toBe(200);
      expect((await fetchMe(page, harness)).balance).toBe(900);
    } finally {
      await harness.close();
    }
  });
});
