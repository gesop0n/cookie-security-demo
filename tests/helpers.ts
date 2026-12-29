import type { Page } from '@playwright/test';
import type { Session } from '../src/app';
import type { TestHarness } from '../src/harness';

export async function loginAs(
  page: Page,
  harness: TestHarness,
  user = 'alice',
): Promise<{ user: string; sid: string; csrfToken: string }> {
  await page.goto(`${harness.appHttpsUrl}/`);
  return page.evaluate(async (u) => {
    const res = await fetch('/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ user: u }),
    });
    if (!res.ok) throw new Error(`login failed: ${res.status}`);
    return res.json() as Promise<{ user: string; sid: string; csrfToken: string }>;
  }, user);
}

export async function fetchMe(page: Page, harness: TestHarness): Promise<Session> {
  await page.goto(`${harness.appHttpsUrl}/`);
  return page.evaluate(async () => {
    const res = await fetch('/me');
    if (!res.ok) throw new Error(`me failed: ${res.status}`);
    return res.json() as Promise<Session>;
  });
}
