import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const httpsPort = process.env.HTTPS_PORT ?? '8443';
const startUrl = `https://app.example.test:${httpsPort}/`;

const chromeCandidates = [
  process.env.CHROME_PATH,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
].filter((p): p is string => Boolean(p));

const chromePath = chromeCandidates.find((p) => fs.existsSync(p));
if (!chromePath) {
  console.error('Google Chrome が見つかりません。環境変数 CHROME_PATH を指定してください。');
  process.exit(1);
}

// 普段使いの Chrome プロファイルと分離しないと --host-resolver-rules が無視される
const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cookie-security-demo-chrome-'));

const args = [
  `--user-data-dir=${userDataDir}`,
  '--no-first-run',
  '--no-default-browser-check',
  '--host-resolver-rules=MAP *.example.test 127.0.0.1, MAP evil.test 127.0.0.1',
  '--ignore-certificate-errors',
  '--auto-open-devtools-for-tabs',
  startUrl,
];

console.log(`Chrome を起動します: ${startUrl}`);
console.log(`一時プロファイル: ${userDataDir}`);

const child = spawn(chromePath, args, { stdio: 'ignore', detached: true });
child.unref();
