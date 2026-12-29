# cookie-security-demo

Cookie 属性とセッション防御（RFC 6265 / RFC 6265bis / RFC 6454）を Hono と Playwright（Google Chrome ＋ Chrome DevTools Protocol）で検証するデモプロジェクトです。

## 実行環境

- Node.js 24 / pnpm 12 / Hono 5 / Playwright 1.66
- ローカルにインストールされた Google Chrome（Playwright の `channel: 'chrome'` を使用）

Chrome の起動オプションに `--host-resolver-rules=MAP *.example.test 127.0.0.1, MAP evil.test 127.0.0.1` を渡すことで、OS の `/etc/hosts` を変更せずに 3 つのホスト（`app.example.test`・`sub.example.test`・`evil.test`）をローカルの Hono サーバーへ振り分けています。

## テスト用証明書の生成

```bash
mkdir -p cert
openssl req -x509 -newkey rsa:2048 \
  -keyout cert/dev.key -out cert/dev.crt \
  -days 30 -nodes \
  -subj "/CN=example.test" \
  -addext "subjectAltName=DNS:example.test,DNS:*.example.test,DNS:evil.test"
```

## コマンド

```bash
pnpm install          # 依存関係のインストール
pnpm run check        # Biome lint + format チェック
pnpm run typecheck    # TypeScript 型チェック
pnpm test             # Playwright 自動テスト実行（13 件）
pnpm run demo         # 手動検証用デモサーバー起動（HTTP :8080 / HTTPS :8443）
pnpm run demo:chrome  # DevTools 付き Google Chrome を一時プロファイルで起動
```

## 自動テストの構成（計 13 件）

`pnpm test` では、HTTP レスポンスと CDP の `blockedReasons`（`SecureOnly`・`OverwriteSecure`・`InvalidPrefix`・`SameSiteLax`）を含めて検証します。

- `tests/01-secure.spec.ts`（3 件）: `Secure` 漏れによる平文漏えい、`Secure` による遮断、非 HTTPS オリジンからの上書き拒否
- `tests/02-domain-and-host-prefix.spec.ts`（3 件）: `Domain` 共有によるセッション固定化、host-only Cookie に対する長い `Path` の同名 Cookie 先頭混入、`__Host-` プレフィックスとログイン時再生成による防御
- `tests/03-samesite-lax-limits.spec.ts`（5 件）: `SameSite=Lax` の基本遮断、3 つの限界（GET 状態変更・兄弟サブドメインの同一サイト判定・未指定 2 分例外 `Lax-allowing-unsafe`）、CSRF トークン併用による防御
- `tests/04-httponly.spec.ts`（2 件）: `HttpOnly` あり／なしでの `document.cookie` 可読性と同一オリジン `fetch`

## DevTools で手動確認する手順

1. ターミナル 1 で `pnpm run demo` を起動する。
2. ターミナル 2 で `pnpm run demo:chrome` を実行する（`/etc/hosts` を変更せず `app.example.test` / `sub.example.test` / `evil.test` へ接続できる）。
3. 画面上のプリセットと操作ボタン・攻撃リンクを押し、Chrome DevTools の **Network → Cookies** や **Application → Cookies** を確認する。
