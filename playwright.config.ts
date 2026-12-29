import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  use: {
    browserName: 'chromium',
    channel: 'chrome',
    ignoreHTTPSErrors: true,
    launchOptions: {
      args: ['--host-resolver-rules=MAP *.example.test 127.0.0.1, MAP evil.test 127.0.0.1'],
    },
  },
});
