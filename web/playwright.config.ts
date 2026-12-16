import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  timeout: 45_000,
  fullyParallel: false,
  workers: 1,
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:18080',
    trace: 'retain-on-failure',
  },
  webServer: {
    command:
      'bash -c "cd .. && rm -rf web/.e2e-data && go run . serve --addr 127.0.0.1:18080 --data-dir web/.e2e-data"',
    url: 'http://127.0.0.1:18080/api/v1/health',
    reuseExistingServer: false,
    timeout: 120_000,
    stdout: 'ignore',
    stderr: 'ignore',
  },
});
