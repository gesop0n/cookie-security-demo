import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { getRequestListener } from '@hono/node-server';
import { type AppConfig, createTargetApp, type ObservedHttpRequest, type Session } from './app';
import { createEvilApp, createSubdomainApp } from './attacker';

export type TestHarness = {
  httpPort: number;
  httpsPort: number;
  appHttpsUrl: string;
  appHttpUrl: string;
  subHttpsUrl: string;
  evilHttpsUrl: string;
  evilHttpUrl: string;
  sessions: Map<string, Session>;
  observedHttpRequests: ObservedHttpRequest[];
  observedTransferCookies: Array<string | undefined>;
  close: () => Promise<void>;
};

function listen(server: http.Server | https.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo;
      resolve(addr.port);
    });
  });
}

function closeServer(server: http.Server | https.Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
    server.closeAllConnections();
  });
}

export async function startHarness(config: AppConfig = {}): Promise<TestHarness> {
  const {
    app: targetApp,
    sessions,
    observedHttpRequests,
    observedTransferCookies,
  } = createTargetApp(config);

  let subApp: ReturnType<typeof createSubdomainApp>;
  let evilApp: ReturnType<typeof createEvilApp>;

  const router = getRequestListener((req, env) => {
    const hostHeader = req.headers.get('host') ?? new URL(req.url).host;
    const hostname = hostHeader.split(':')[0];

    if (hostname === 'app.example.test') return targetApp.fetch(req, env);
    if (hostname === 'sub.example.test') return subApp.fetch(req, env);
    if (hostname === 'evil.test') return evilApp.fetch(req, env);
    return new Response(`unknown host: ${hostname}`, { status: 404 });
  });

  const certDir = path.resolve(process.cwd(), 'cert');
  const httpServer = http.createServer(router);
  const httpsServer = https.createServer(
    {
      key: fs.readFileSync(path.join(certDir, 'dev.key')),
      cert: fs.readFileSync(path.join(certDir, 'dev.crt')),
    },
    router,
  );

  const [httpPort, httpsPort] = await Promise.all([listen(httpServer), listen(httpsServer)]);

  const appHttpsUrl = `https://app.example.test:${httpsPort}`;
  const appHttpUrl = `http://app.example.test:${httpPort}`;
  const subHttpsUrl = `https://sub.example.test:${httpsPort}`;
  const evilHttpsUrl = `https://evil.test:${httpsPort}`;
  const evilHttpUrl = `http://evil.test:${httpPort}`;

  subApp = createSubdomainApp(appHttpsUrl);
  evilApp = createEvilApp(appHttpsUrl, appHttpUrl);

  return {
    httpPort,
    httpsPort,
    appHttpsUrl,
    appHttpUrl,
    subHttpsUrl,
    evilHttpsUrl,
    evilHttpUrl,
    sessions,
    observedHttpRequests,
    observedTransferCookies,
    close: async () => {
      await Promise.all([closeServer(httpServer), closeServer(httpsServer)]);
    },
  };
}
