import { Hono } from 'hono';

export function createSubdomainApp(appHttpsUrl: string) {
  const app = new Hono();

  // Domain 属性を指定して親・兄弟ドメイン向けの Cookie を注入する（Cookie Tossing）
  app.get('/toss', (c) => {
    const name = c.req.query('name') ?? 'sid';
    const value = c.req.query('value') ?? 'attacker-sid';
    const domain = c.req.query('domain') ?? 'example.test';
    const cookiePath = c.req.query('path') ?? '/';
    const secure = c.req.query('secure') === 'true';

    const parts = [`${name}=${value}`, `Path=${cookiePath}`];
    if (domain) parts.push(`Domain=${domain}`);
    if (secure) parts.push('Secure');

    c.header('Set-Cookie', parts.join('; '));
    return c.html('<!doctype html><html><body>cookie tossed</body></html>');
  });

  // 同一サイト（同じ登録可能ドメイン example.test）から app.example.test へ POST するページ
  app.get('/same-site-post', (c) => {
    const amount = c.req.query('amount') ?? '100';
    return c.html(`<!doctype html>
<html>
  <body>
    <form id="csrf-form" method="POST" action="${appHttpsUrl}/transfer">
      <input type="hidden" name="amount" value="${amount}" />
      <button type="submit">submit</button>
    </form>
  </body>
</html>`);
  });

  return app;
}

export function createEvilApp(appHttpsUrl: string, appHttpUrl: string) {
  const app = new Hono();

  // 平文 HTTP リクエストを誘発して Secure なし Cookie を漏えいさせるページ
  app.get('/leak-http', (c) => {
    return c.html(`<!doctype html>
<html>
  <body>
    <img src="${appHttpUrl}/pixel" alt="pixel" />
  </body>
</html>`);
  });

  // クロスサイトからのトップレベル POST フォーム
  app.get('/csrf-post', (c) => {
    const amount = c.req.query('amount') ?? '100';
    return c.html(`<!doctype html>
<html>
  <body>
    <form id="csrf-form" method="POST" action="${appHttpsUrl}/transfer">
      <input type="hidden" name="amount" value="${amount}" />
      <button type="submit">submit</button>
    </form>
  </body>
</html>`);
  });

  // クロスサイトからのサブリソース POST（fetch）
  app.get('/csrf-subresource-post', (c) => {
    const amount = c.req.query('amount') ?? '100';
    return c.html(`<!doctype html>
<html>
  <body>
    <button id="fire">fire</button>
    <script>
      document.getElementById('fire').addEventListener('click', async () => {
        const body = new URLSearchParams({ amount: '${amount}' });
        await fetch('${appHttpsUrl}/transfer', {
          method: 'POST',
          mode: 'no-cors',
          credentials: 'include',
          body,
        });
        document.body.dataset.done = 'true';
      });
    </script>
  </body>
</html>`);
  });

  // クロスサイトからのトップレベル GET 遷移
  app.get('/csrf-get', (c) => {
    const amount = c.req.query('amount') ?? '100';
    return c.html(`<!doctype html>
<html>
  <body>
    <a id="attack-link" href="${appHttpsUrl}/transfer?amount=${amount}">open</a>
  </body>
</html>`);
  });

  return app;
}
