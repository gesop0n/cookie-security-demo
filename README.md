# cookie-security-demo

Cookie 属性とセッション防御（RFC 6265 / RFC 6265bis / RFC 6454）を Hono と Playwright（Google Chrome）で検証するデモプロジェクトです。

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
pnpm run check        # Biome lint + format チェック
pnpm run typecheck    # TypeScript 型チェック
pnpm test             # Playwright 自動テスト実行（13 件）
pnpm run demo         # 手動検証用デモサーバー起動（HTTP :8080 / HTTPS :8443）
pnpm run demo:chrome  # DevTools 付き Google Chrome を一時プロファイルで起動
```

## DevTools で手動確認・スクリーンショットを撮る手順

1. ターミナル 1 で `pnpm run demo` を起動する。
2. ターミナル 2 で `pnpm run demo:chrome` を実行する（`/etc/hosts` を変更せず `app.example.test` / `sub.example.test` / `evil.test` へ接続できる）。
3. 画面上のプリセットと操作ボタン・攻撃リンクを押し、Chrome DevTools の **Network → Cookies** や **Application → Cookies** を確認する。
