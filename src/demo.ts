import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { getRequestListener } from '@hono/node-server';
import { Hono } from 'hono';
import { type AppConfig, buildSetCookie, createTargetApp } from './app.ts';
import { createEvilApp, createSubdomainApp } from './attacker.ts';

type PresetId =
  | 'exp1-vuln'
  | 'exp1-safe'
  | 'exp2-vuln'
  | 'exp2-safe'
  | 'exp3-get'
  | 'exp3-subdomain'
  | 'exp3-unspecified'
  | 'exp3-safe'
  | 'exp4-vuln'
  | 'exp4-safe';

type Preset = {
  id: PresetId;
  label: string;
  description: string;
  config: AppConfig;
};

const PRESETS: Preset[] = [
  {
    id: 'exp1-vuln',
    label: '実験 1（脆弱）: Secure なし',
    description: 'HttpOnly + SameSite=Lax のみ。平文 HTTP /pixel へ遷移すると sid が漏えいする。',
    config: { cookieName: 'sid', secure: false, httpOnly: true, sameSite: 'Lax' },
  },
  {
    id: 'exp1-safe',
    label: '実験 1（防御）: Secure あり',
    description: '平文 HTTP へ送信されず、HTTP /overwrite からの上書きも拒否される。',
    config: { cookieName: 'sid', secure: true, httpOnly: true, sameSite: 'Lax' },
  },
  {
    id: 'exp2-vuln',
    label: '実験 2（脆弱）: host-only (sid)',
    description:
      'sub.example.test から Path=/transfer で同名 sid を注入すると Application > Cookies に 2 行並び、先頭が乗っ取られる。',
    config: { cookieName: 'sid', path: '/', secure: true, httpOnly: true, sameSite: 'Lax' },
  },
  {
    id: 'exp2-safe',
    label: '実験 2（防御）: __Host-sid',
    description:
      'sub.example.test からの __Host-sid 注入が Network > Cookies で警告付きブロックされる。',
    config: {
      cookieName: '__Host-sid',
      path: '/',
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      regenerateSessionOnLogin: true,
    },
  },
  {
    id: 'exp3-get',
    label: '実験 3（限界 A）: Lax + GET 送金許可',
    description: 'evil.test からの POST は弾かれるが、GET リンク遷移では送金が成立する。',
    config: {
      cookieName: 'sid',
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      allowGetTransfer: true,
    },
  },
  {
    id: 'exp3-subdomain',
    label: '実験 3（限界 B）: Strict（兄弟サブドメイン）',
    description: 'sub.example.test は同一サイト扱いのため SameSite=Strict でも POST が通る。',
    config: {
      cookieName: 'sid',
      secure: true,
      httpOnly: true,
      sameSite: 'Strict',
      checkCsrfToken: false,
    },
  },
  {
    id: 'exp3-unspecified',
    label: '実験 3（限界 C）: SameSite 未指定',
    description: '発行から 2 分以内のクロスサイト POST に Cookie が付与される。',
    config: {
      cookieName: 'sid',
      secure: true,
      httpOnly: true,
      sameSite: undefined,
      checkCsrfToken: false,
    },
  },
  {
    id: 'exp3-safe',
    label: '実験 3（防御）: __Host- + Lax + CSRF トークン',
    description: 'GET 405・兄弟 POST 403・外部 POST 401 となり、正規送金のみ成功する。',
    config: {
      cookieName: '__Host-sid',
      secure: true,
      httpOnly: true,
      sameSite: 'Lax',
      allowGetTransfer: false,
      checkCsrfToken: true,
    },
  },
  {
    id: 'exp4-vuln',
    label: '実験 4（脆弱）: HttpOnly なし',
    description: 'document.cookie からセッション ID がそのまま読み取れる。',
    config: { cookieName: 'sid', secure: true, httpOnly: false, sameSite: 'Lax' },
  },
  {
    id: 'exp4-safe',
    label: '実験 4（防御と限界）: HttpOnly あり',
    description: 'document.cookie は空になるが、同一オリジン上の fetch(/transfer) は通る。',
    config: { cookieName: 'sid', secure: true, httpOnly: true, sameSite: 'Lax' },
  },
];

const httpPort = Number(process.env.HTTP_PORT ?? '8080');
const httpsPort = Number(process.env.HTTPS_PORT ?? '8443');
const appHttpsUrl = `https://app.example.test:${httpsPort}`;
const appHttpUrl = `http://app.example.test:${httpPort}`;
const subHttpsUrl = `https://sub.example.test:${httpsPort}`;
const evilHttpsUrl = `https://evil.test:${httpsPort}`;

let activePreset: Preset = PRESETS[0];
let targetState = createDemoTarget(activePreset.config);

function createDemoTarget(config: AppConfig) {
  const created = createTargetApp(config);
  // 実験 2（Cookie Tossing）で攻撃者セッションの乗っ取りを確認できるように事前登録しておく
  created.sessions.set('attacker-session-id', {
    sid: 'attacker-session-id',
    user: 'mallory',
    balance: 1000,
    csrfToken: 'mallory-csrf',
  });
  return created;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function renderDashboardHtml(): string {
  const sampleSetCookie = buildSetCookie(
    activePreset.config.cookieName ?? 'sid',
    '<random-sid>',
    activePreset.config,
  );

  const presetButtons = PRESETS.map((p) => {
    const active = p.id === activePreset.id ? ' active' : '';
    return `<button class="preset${active}" data-preset="${p.id}">${escapeHtml(p.label)}</button>`;
  }).join('');

  return `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <title>Cookie Security Demo</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Hiragino Sans", sans-serif; max-width: 960px; margin: 24px auto; padding: 0 16px; color: #1f2328; line-height: 1.5; }
    h1 { font-size: 22px; margin-bottom: 6px; }
    h2 { font-size: 16px; margin: 20px 0 8px; border-bottom: 1px solid #d0d7de; padding-bottom: 4px; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #f6f8fa; border-radius: 6px; }
    code { padding: 2px 6px; font-size: 12.5px; }
    pre { padding: 12px; font-size: 12.5px; overflow-x: auto; border: 1px solid #d0d7de; }
    .presets { display: flex; flex-wrap: wrap; gap: 6px; }
    button { cursor: pointer; padding: 6px 10px; border: 1px solid #d0d7de; border-radius: 6px; background: #ffffff; font-size: 12.5px; }
    button:hover { background: #f3f4f6; }
    button.preset.active { background: #0969da; color: #ffffff; border-color: #0969da; }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
    .links { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 10px; }
    .card { border: 1px solid #d0d7de; border-radius: 8px; padding: 10px 12px; background: #ffffff; }
    .card h3 { margin: 0 0 6px; font-size: 13.5px; }
    .card a { display: block; margin: 4px 0; color: #0969da; font-size: 13px; text-decoration: none; }
    .card a:hover { text-decoration: underline; }
    .banner { background: #ddf4ff; border: 1px solid #54aeff; border-radius: 8px; padding: 10px 12px; margin: 12px 0; }
  </style>
</head>
<body>
  <h1>Cookie Security Demo（app.example.test）</h1>
  <div class="banner">
    <div><strong>現在のプリセット:</strong> ${escapeHtml(activePreset.label)}</div>
    <div>${escapeHtml(activePreset.description)}</div>
    <div><strong>発行される Set-Cookie:</strong> <code>Set-Cookie: ${escapeHtml(sampleSetCookie)}</code></div>
  </div>

  <h2>1. プリセット切替（切替後は DevTools の Application → Cookies で既存 Cookie を消すと見やすいです）</h2>
  <div class="presets">${presetButtons}</div>

  <h2>2. 正規アプリ操作（app.example.test）</h2>
  <div class="actions">
    <button id="btn-login">POST /login（alice）</button>
    <button id="btn-me">GET /me（残高・セッション確認）</button>
    <button id="btn-transfer">POST /transfer（CSRF トークンなし）</button>
    <button id="btn-transfer-csrf">POST /transfer（CSRF トークン付き）</button>
    <button id="btn-doc-cookie">document.cookie を表示</button>
  </div>
  <pre id="output">ここに実行結果が表示されます</pre>

  <h2>3. 攻撃・検証リンク（DevTools の Network / Application タブを見ながらクリック）</h2>
  <div class="links">
    <div class="card">
      <h3>実験 1: Secure 属性</h3>
      <a href="${appHttpUrl}/pixel" target="_blank">平文 HTTP 遷移（http://app.example.test/pixel）</a>
      <a href="${appHttpUrl}/overwrite?value=injected-by-http&secure=false" target="_blank">非 HTTPS 上書き（Secure なし）</a>
      <a href="${appHttpUrl}/overwrite?value=injected-secure&secure=true" target="_blank">非 HTTPS 上書き（Secure あり）</a>
    </div>
    <div class="card">
      <h3>実験 2: Domain 上書きと __Host-</h3>
      <a href="${subHttpsUrl}/toss?name=sid&value=attacker-session-id&domain=example.test&path=/transfer&secure=true" target="_blank">sub.example.test から sid を Path=/transfer で注入</a>
      <a href="${subHttpsUrl}/toss?name=__Host-sid&value=attacker-host-sid&domain=example.test&path=/&secure=true" target="_blank">sub.example.test から __Host-sid 注入を試みる</a>
    </div>
    <div class="card">
      <h3>実験 3: SameSite=Lax の限界</h3>
      <a href="${evilHttpsUrl}/csrf-post?amount=100" target="_blank">evil.test からクロスサイト POST フォーム</a>
      <a href="${evilHttpsUrl}/csrf-get?amount=300" target="_blank">evil.test からトップレベル GET リンク</a>
      <a href="${subHttpsUrl}/same-site-post?amount=250" target="_blank">sub.example.test（同一サイト）から POST フォーム</a>
    </div>
  </div>

  <script>
    const out = document.getElementById('output');
    let latestCsrfToken = '';
    const show = (label, data) => {
      out.textContent = label + '\\n' + (typeof data === 'string' ? data : JSON.stringify(data, null, 2));
    };

    for (const btn of document.querySelectorAll('button.preset')) {
      btn.addEventListener('click', async () => {
        await fetch('/demo/preset', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: btn.dataset.preset }),
        });
        location.reload();
      });
    }

    document.getElementById('btn-login').addEventListener('click', async () => {
      const res = await fetch('/login', { method: 'POST' });
      const data = await res.json();
      if (data.csrfToken) latestCsrfToken = data.csrfToken;
      show('POST /login (' + res.status + ')', data);
    });

    document.getElementById('btn-me').addEventListener('click', async () => {
      const res = await fetch('/me');
      const data = await res.json();
      if (data.csrfToken) latestCsrfToken = data.csrfToken;
      show('GET /me (' + res.status + ')', data);
    });

    document.getElementById('btn-transfer').addEventListener('click', async () => {
      const res = await fetch('/transfer', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ amount: 100 }),
      });
      show('POST /transfer (' + res.status + ')', await res.json());
    });

    document.getElementById('btn-transfer-csrf').addEventListener('click', async () => {
      const res = await fetch('/transfer', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-csrf-token': latestCsrfToken,
        },
        body: JSON.stringify({ amount: 100 }),
      });
      show('POST /transfer with CSRF (' + res.status + ')', await res.json());
    });

    document.getElementById('btn-doc-cookie').addEventListener('click', () => {
      console.log('document.cookie =>', document.cookie);
      show('document.cookie', JSON.stringify(document.cookie));
    });
  </script>
</body>
</html>`;
}

const demoOverlay = new Hono();
demoOverlay.get('/', (c) => c.html(renderDashboardHtml()));
demoOverlay.post('/demo/preset', async (c) => {
  const body = await c.req.json<{ id?: string }>().catch(() => ({ id: undefined }));
  const found = PRESETS.find((p) => p.id === body.id);
  if (!found) {
    return c.json({ error: 'unknown preset' }, 400);
  }
  activePreset = found;
  targetState = createDemoTarget(activePreset.config);
  console.log(`\n[PRESET] ${activePreset.id} (${activePreset.label})`);
  return c.json({ ok: true, preset: activePreset.id });
});

const subApp = createSubdomainApp(appHttpsUrl);
const evilApp = createEvilApp(appHttpsUrl, appHttpUrl);

function createRouter(scheme: 'HTTP' | 'HTTPS') {
  return getRequestListener(async (req, env) => {
    const url = new URL(req.url);
    const hostHeader = req.headers.get('host') ?? url.host;
    const hostname = hostHeader.split(':')[0];

    let res: Response;
    if (hostname === 'app.example.test') {
      if (url.pathname === '/' || url.pathname === '/demo/preset') {
        res = await demoOverlay.fetch(req, env);
      } else {
        res = await targetState.app.fetch(req, env);
      }
    } else if (hostname === 'sub.example.test') {
      res = await subApp.fetch(req, env);
    } else if (hostname === 'evil.test') {
      res = await evilApp.fetch(req, env);
    } else {
      res = new Response(`unknown host: ${hostname}`, { status: 404 });
    }

    if (url.pathname !== '/favicon.ico' && url.pathname !== '/demo/preset') {
      const reqCookie = req.headers.get('cookie');
      const setCookie = res.headers.get('set-cookie');
      console.log(
        `[${scheme}] ${req.method} ${hostname}${url.pathname}${url.search} -> ${res.status}`,
      );
      if (reqCookie) console.log(`  Cookie: ${reqCookie}`);
      if (setCookie) console.log(`  Set-Cookie: ${setCookie}`);
    }

    return res;
  });
}

const certDir = path.resolve(process.cwd(), 'cert');
const httpServer = http.createServer(createRouter('HTTP'));
const httpsServer = https.createServer(
  {
    key: fs.readFileSync(path.join(certDir, 'dev.key')),
    cert: fs.readFileSync(path.join(certDir, 'dev.crt')),
  },
  createRouter('HTTPS'),
);

httpServer.listen(httpPort, '127.0.0.1', () => {
  console.log(`HTTP  listening: ${appHttpUrl}`);
});

httpsServer.listen(httpsPort, '127.0.0.1', () => {
  console.log(`HTTPS listening: ${appHttpsUrl}`);
  console.log(`  sub  : ${subHttpsUrl}`);
  console.log(`  evil : ${evilHttpsUrl}`);
  console.log(
    '別ターミナルで `pnpm run demo:chrome` を実行すると DevTools 付き Chrome が開きます。',
  );
});
