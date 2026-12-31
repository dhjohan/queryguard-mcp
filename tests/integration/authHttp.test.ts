import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type AuthConfig, createAuthRuntime } from '../../src/auth/jwt.js';
import type { Catalog } from '../../src/db/catalog.js';
import { createCatalog } from '../../src/db/catalog.js';
import { checkPoolHealth, createDbPool } from '../../src/db/pool.js';
import { createHttpApp, type HttpApp } from '../../src/http.js';
import { createMrtrRequestState } from '../../src/mcp/requestState.js';
import { createPiiRuleResolver, loadPolicy, type Policy } from '../../src/policy/schema.js';
import { rpc } from '../helpers/mcpRpc.js';

/**
 * Phase 6a integration suite: bearer authentication over HTTP against the
 * live sandbox Postgres - the 401/403 challenge ladder, the RFC 9728
 * protected-resource document, per-operation scope gates, the
 * `query:approve_expensive` step-up (structured refusal, never executes,
 * never re-elicits), and the cross-user `requestState` replay: a state
 * minted for alice cannot be echoed by bob (HTTP 200 + JSON-RPC -32602).
 * Tokens are signed locally with a per-run key pair and verified through an
 * injected JWKS (`keySet` seam) - no network, no real issuer.
 *
 * The strict `soft_total_cost: 50` override puts the audit 'login' probe in
 * the soft zone, mirroring the MRTR suite.
 */

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

const SOFT_ZONE_SQL = "SELECT * FROM audit_events WHERE event_type = 'login'";
const FORM_CAPS = { elicitation: { form: {} } };
const TEST_SECRET = randomBytes(48).toString('base64');

const AUTH_CONFIG: AuthConfig = {
  issuer: 'https://issuer.example.com',
  audience: 'https://mcp.example.com',
  jwksUrl: 'https://issuer.example.com/.well-known/jwks.json',
  algorithms: ['RS256'],
  clockToleranceSeconds: 5,
  allowInsecureIssuer: false,
};
const KID = 'auth-http-test';

interface ToolCallResult {
  resultType?: string;
  isError?: boolean;
  requestState?: string;
  content?: Array<{ text: string }>;
  structuredContent?: Record<string, unknown>;
}

function toolPayload(result: ToolCallResult | undefined): Record<string, unknown> {
  return JSON.parse(result?.content?.[0]?.text ?? '{}') as Record<string, unknown>;
}

function bearer(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

describe('Phase 6a - bearer auth over HTTP (integration)', () => {
  let app: HttpApp;
  let baseUrl: string;
  let pool: ReturnType<typeof createDbPool>;
  let privateKey: Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];

  async function signToken(sub: string, scope: string): Promise<string> {
    return new SignJWT({ scope })
      .setProtectedHeader({ alg: 'RS256', kid: KID })
      .setSubject(sub)
      .setIssuer(AUTH_CONFIG.issuer)
      .setAudience(AUTH_CONFIG.audience)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(privateKey);
  }

  beforeAll(async () => {
    pool = createDbPool(connectionString);
    try {
      await pool.query('SELECT 1');
    } catch (error) {
      throw new Error(
        'cannot reach the sandbox Postgres; start it with `docker compose up -d --wait`',
        { cause: error },
      );
    }
    const policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));
    const strictPolicy: Policy = {
      ...policy,
      budgets: { ...policy.budgets, soft_total_cost: 50 },
    };
    const catalog: Catalog = createCatalog(pool, {
      resolvePiiRule: createPiiRuleResolver(policy),
    });
    const mrtr = createMrtrRequestState({ MRTR_HMAC_SECRET: TEST_SECRET });
    if (mrtr === undefined) {
      throw new Error('narrowing guard: the test secret must build a codec');
    }
    const { publicKey, privateKey: generatedPrivateKey } = await generateKeyPair('RS256');
    privateKey = generatedPrivateKey;
    const publicJwk = await exportJWK(publicKey);
    const keySet = createLocalJWKSet({
      keys: [{ ...publicJwk, kid: KID, alg: 'RS256', use: 'sig' }],
    });
    const auth = createAuthRuntime(AUTH_CONFIG, { keySet });
    app = createHttpApp({
      readinessCheck: () => checkPoolHealth(pool),
      serverDeps: { pool, policy: strictPolicy, catalog, mrtr },
      auth,
      rateLimiter: false,
    });
    await new Promise<void>((resolve) => app.server.listen(0, resolve));
    baseUrl = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      app.server.close((error?: Error) => (error ? reject(error) : resolve()));
    });
    await app.close();
    await pool.end();
  });

  it('serves /healthz without a token even when auth is enabled', async () => {
    const response = await fetch(`${baseUrl}/healthz`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: 'ok' });
  });

  it('serves the RFC 9728 protected-resource document without a token', async () => {
    const response = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    expect(response.status).toBe(200);
    expect(response.headers.get('access-control-allow-origin')).toBe('*');
    const body = (await response.json()) as {
      resource?: string;
      authorization_servers?: string[];
      scopes_supported?: string[];
      resource_name?: string;
    };
    expect(body.resource?.startsWith(AUTH_CONFIG.audience)).toBe(true);
    expect(body.authorization_servers).toContain(AUTH_CONFIG.issuer);
    expect(body.scopes_supported).toContain('schema:read');
    expect(body.scopes_supported).toContain('query:approve_expensive');
    expect(body.resource_name).toBe('queryguard-mcp');
  });

  it('answers 401 with a Bearer challenge when the token is missing', async () => {
    const { status, headers } = await rpc(baseUrl, 'server/discover');
    expect(status).toBe(401);
    expect(headers.get('www-authenticate')).toContain('Bearer');
  });

  it('answers 401 for a malformed bearer token', async () => {
    const { status } = await rpc(
      baseUrl,
      'server/discover',
      {},
      {
        headers: bearer('not-a-jwt'),
      },
    );
    expect(status).toBe(401);
  });

  it('answers 403 insufficient_scope for a valid token lacking the operation scope', async () => {
    const token = await signToken('alice', 'schema:read');
    const { status, body } = await rpc(
      baseUrl,
      'tools/call',
      { name: 'explain_query', arguments: { sql: 'SELECT 1' } },
      { headers: bearer(token) },
    );
    expect(status).toBe(403);
    expect((body as unknown as { error?: string }).error).toBe('insufficient_scope');
  });

  it('answers 403 insufficient_scope for a resource outside the schema:read scope', async () => {
    const token = await signToken('alice', 'query:execute');
    const { status, body } = await rpc(
      baseUrl,
      'resources/read',
      { uri: 'policy://summary' },
      { headers: bearer(token) },
    );
    expect(status).toBe(403);
    expect((body as unknown as { error?: string }).error).toBe('insufficient_scope');
  });

  it('serves a resource read for a token carrying schema:read', async () => {
    const token = await signToken('alice', 'schema:read');
    const { status, body } = await rpc(
      baseUrl,
      'resources/read',
      { uri: 'policy://summary' },
      { headers: bearer(token) },
    );
    expect(status).toBe(200);
    expect(body.result?.ttlMs).toBe(60000);
  });

  it('refuses the over-budget path for a token without query:approve_expensive (no elicitation)', async () => {
    const token = await signToken('alice', 'query:execute');
    const { status, body } = await rpc(
      baseUrl,
      'tools/call',
      { name: 'execute_query', arguments: { sql: SOFT_ZONE_SQL } },
      { headers: bearer(token), clientCapabilities: FORM_CAPS },
    );
    expect(status).toBe(200);
    const result = body.result as ToolCallResult | undefined;
    expect(result?.isError).toBe(true);
    expect(result?.resultType).not.toBe('input_required');
    expect(result?.requestState).toBeUndefined();
    const payload = toolPayload(result);
    expect(payload.error).toBe('insufficient_scope');
    expect(payload.required_scope).toBe('query:approve_expensive');
  });

  it('refuses a round-2 approval for a token without query:approve_expensive (same principal)', async () => {
    // Minted by the same subject with the full scope set...
    const full = await signToken('mallory', 'query:execute query:approve_expensive');
    const { body: mintBody } = await rpc(
      baseUrl,
      'tools/call',
      { name: 'execute_query', arguments: { sql: SOFT_ZONE_SQL } },
      { headers: bearer(full), clientCapabilities: FORM_CAPS },
    );
    const minted = mintBody.result as ToolCallResult | undefined;
    expect(minted?.resultType).toBe('input_required');
    const state = minted?.requestState;
    expect(typeof state).toBe('string');
    // ...retried by that same subject without the approve scope.
    const stripped = await signToken('mallory', 'query:execute');
    const { status, body } = await rpc(
      baseUrl,
      'tools/call',
      {
        name: 'execute_query',
        arguments: { sql: SOFT_ZONE_SQL },
        requestState: state,
        inputResponses: { approval: { action: 'accept', content: { approve: true } } },
      },
      { headers: bearer(stripped), clientCapabilities: FORM_CAPS },
    );
    expect(status).toBe(200);
    const result = body.result as ToolCallResult | undefined;
    expect(result?.isError).toBe(true);
    expect(result?.structuredContent?.rows).toBeUndefined();
    expect(toolPayload(result).error).toBe('insufficient_scope');
  });

  it('mints an approval for a token with the full scope set (round 1 elicits)', async () => {
    const token = await signToken('alice', 'query:execute query:approve_expensive');
    const { status, body } = await rpc(
      baseUrl,
      'tools/call',
      { name: 'execute_query', arguments: { sql: SOFT_ZONE_SQL } },
      { headers: bearer(token), clientCapabilities: FORM_CAPS },
    );
    expect(status).toBe(200);
    const result = body.result as ToolCallResult | undefined;
    expect(result?.resultType).toBe('input_required');
    expect(typeof result?.requestState).toBe('string');
  });

  it('rejects a requestState minted for alice when echoed by bob (cross-user replay)', async () => {
    const alice = await signToken('alice', 'query:execute query:approve_expensive');
    const { body: mintBody } = await rpc(
      baseUrl,
      'tools/call',
      { name: 'execute_query', arguments: { sql: SOFT_ZONE_SQL } },
      { headers: bearer(alice), clientCapabilities: FORM_CAPS },
    );
    const state = (mintBody.result as ToolCallResult | undefined)?.requestState;
    expect(typeof state).toBe('string');
    const bob = await signToken('bob', 'query:execute query:approve_expensive');
    const { status, body } = await rpc(
      baseUrl,
      'tools/call',
      {
        name: 'execute_query',
        arguments: { sql: SOFT_ZONE_SQL },
        requestState: state,
        inputResponses: { approval: { action: 'accept', content: { approve: true } } },
      },
      { headers: bearer(bob), clientCapabilities: FORM_CAPS },
    );
    // Seam errors are JSON-RPC errors on HTTP 200 (not 400).
    expect(status).toBe(200);
    expect(body.error?.code).toBe(-32602);
  });
});
