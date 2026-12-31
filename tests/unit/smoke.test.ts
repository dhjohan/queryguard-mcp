import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createHttpApp, type HttpApp } from '../../src/http.js';

/**
 * Step 1 vertical-slice smoke test: proves the toolchain, the HTTP surface,
 * and the strict 2026-07-28 posture (2025-era traffic is rejected) work
 * end to end. Deep protocol conformance lands in Phase 4 with a real MCP
 * client.
 */
describe('http surface', () => {
  let app: HttpApp;
  let baseUrl: string;

  beforeAll(async () => {
    app = createHttpApp({ rateLimiter: false });
    await new Promise<void>((resolve) => app.server.listen(0, resolve));
    const address = app.server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      app.server.close((error?: Error) => (error ? reject(error) : resolve()));
    });
    await app.close();
  });

  it('answers /healthz with 200', async () => {
    const response = await fetch(`${baseUrl}/healthz`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: 'ok' });
  });

  it('answers /healthz with a query string (path normalized before matching)', async () => {
    const response = await fetch(`${baseUrl}/healthz?probe=1`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: 'ok' });
  });

  it('reports not_ready on /readyz when no database probe is configured', async () => {
    const response = await fetch(`${baseUrl}/readyz`);
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ status: 'not_ready' });
  });

  it('rejects 2025-era initialize traffic on the strict endpoint', async () => {
    const response = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'smoke-test', version: '0.0.0' },
        },
      }),
    });
    // legacy: 'reject' answers claim-less 2025-era requests with an
    // unsupported-protocol-version error instead of serving them.
    expect(response.status).toBe(400);
    const body: unknown = await response.json();
    expect(body).toHaveProperty('error');
  });
});
