import { type ChildProcess, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Catalog } from '../../src/db/catalog.js';
import { createCatalog } from '../../src/db/catalog.js';
import { checkPoolHealth, createDbPool } from '../../src/db/pool.js';
import { createHttpApp, type HttpApp } from '../../src/http.js';
import { createMrtrRequestState } from '../../src/mcp/requestState.js';
import { createPiiRuleResolver, loadPolicy, type Policy } from '../../src/policy/schema.js';
import { type RpcOptions, rpc } from '../helpers/mcpRpc.js';

/**
 * Phase 5b integration suite: the `execute_query` MRTR `input_required` flow
 * over HTTP against the live sandbox Postgres — mint, verified retry,
 * declined/absent/invalid-state refusals (never re-eliciting), the
 * `elicitation.form` capability gate, the frozen `-32602` for a tampered
 * state, swapped-SQL binding, disabled-MRTR posture, and the two-replica
 * cross-process flow sharing only `MRTR_HMAC_SECRET` (`PLAN.md` Phase 5
 * items 1-4).
 *
 * Sandbox facts (see the Phase 4/5 plan appendices): audit_events (50k rows,
 * no index on event_type) plans the 'login' query at cost ~1414 — ALLOW under
 * the default soft_total_cost (5000), soft-zone NEEDS_CONFIRMATION under the
 * strict 50; `SELECT id FROM users LIMIT 1` plans at cost ~344 — also soft
 * zone under the strict policy, which is what makes it a swapped-SQL probe.
 */

const connectionString =
  process.env.DATABASE_URL ??
  'postgres://queryguard_ro:change_me_local_only@127.0.0.1:5432/queryguard';

const SOFT_ZONE_SQL = "SELECT * FROM audit_events WHERE event_type = 'login'";
// Also soft-zone under the strict policy (full PK index scan over 10k rows,
// cost ~344: over soft 50, under hard 50000, no Seq Scan) — so a mismatched
// grant surfaces as approval_invalid rather than a plain execution.
const SWAPPED_SQL = 'SELECT id FROM users';

/** A fresh per-run secret: both in-process apps and both replicas share it. */
const TEST_SECRET = randomBytes(48).toString('base64');

const FORM_CAPS = { elicitation: { form: {} } };

interface ToolCallResult {
  resultType?: string;
  isError?: boolean;
  requestState?: string;
  content?: Array<{ text: string }>;
  structuredContent?: Record<string, unknown>;
  inputRequests?: Record<
    string,
    {
      method?: string;
      params?: {
        mode?: string;
        message?: string;
        requestedSchema?: { properties?: Record<string, { type?: string }> };
      };
    }
  >;
}

function toolPayload(result: ToolCallResult | undefined): Record<string, unknown> {
  return JSON.parse(result?.content?.[0]?.text ?? '{}') as Record<string, unknown>;
}

function mrtrCall(baseUrl: string, params: Record<string, unknown>): ReturnType<typeof rpc> {
  const options: RpcOptions = { clientCapabilities: FORM_CAPS };
  return rpc(baseUrl, 'tools/call', { name: 'execute_query', ...params }, options);
}

describe('Phase 5b — MRTR input_required flow (integration)', () => {
  let pool: ReturnType<typeof createDbPool>;
  let catalog: Catalog;
  let policy: Policy;

  let mrtrApp: HttpApp;
  let mrtrUrl: string;
  let plainApp: HttpApp;
  let plainUrl: string;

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
    policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));
    const strictPolicy: Policy = {
      ...policy,
      budgets: { ...policy.budgets, soft_total_cost: 50 },
    };
    catalog = createCatalog(pool, { resolvePiiRule: createPiiRuleResolver(policy) });
    const mrtr = createMrtrRequestState({ MRTR_HMAC_SECRET: TEST_SECRET });
    if (mrtr === undefined) {
      throw new Error('narrowing guard: the test secret must build a codec');
    }
    mrtrApp = createHttpApp({
      readinessCheck: () => checkPoolHealth(pool),
      serverDeps: { pool, policy: strictPolicy, catalog, mrtr },
      rateLimiter: false,
    });
    // Same strict policy, MRTR disabled (no secret): soft-zone queries must
    // keep the structured refusal even when the client declares the form
    // capability (fail-safe, not fail-open).
    plainApp = createHttpApp({
      serverDeps: { pool, policy: strictPolicy, catalog },
      rateLimiter: false,
    });
    await new Promise<void>((resolve) => mrtrApp.server.listen(0, resolve));
    await new Promise<void>((resolve) => plainApp.server.listen(0, resolve));
    mrtrUrl = `http://127.0.0.1:${(mrtrApp.server.address() as AddressInfo).port}`;
    plainUrl = `http://127.0.0.1:${(plainApp.server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      mrtrApp.server.close((error?: Error) => (error ? reject(error) : resolve()));
    });
    await new Promise<void>((resolve, reject) => {
      plainApp.server.close((error?: Error) => (error ? reject(error) : resolve()));
    });
    await mrtrApp.close();
    await plainApp.close();
    await pool.end();
  });

  async function mintApproval(): Promise<ToolCallResult> {
    const { status, body } = await mrtrCall(mrtrUrl, { arguments: { sql: SOFT_ZONE_SQL } });
    expect(status).toBe(200);
    const result = body.result as ToolCallResult | undefined;
    expect(result?.resultType).toBe('input_required');
    expect(typeof result?.requestState).toBe('string');
    return result as ToolCallResult;
  }

  it('mints an approval request for a soft-zone query (elicitation.form declared)', async () => {
    const result = await mintApproval();
    expect(result.isError).toBeUndefined();
    expect(result.structuredContent).toBeUndefined();
    expect(result.requestState?.startsWith('v1.')).toBe(true);
    const approval = result.inputRequests?.approval;
    expect(approval?.method).toBe('elicitation/create');
    expect(approval?.params?.mode).toBe('form');
    expect(approval?.params?.message).toContain('soft cost budget');
    expect(approval?.params?.requestedSchema?.properties?.approve?.type).toBe('boolean');
  });

  it('executes the approved retry and stays stateless across rounds', async () => {
    const minted = await mintApproval();
    const { status, body, headers } = await mrtrCall(mrtrUrl, {
      arguments: { sql: SOFT_ZONE_SQL },
      requestState: minted.requestState,
      inputResponses: { approval: { action: 'accept', content: { approve: true } } },
    });
    expect(status).toBe(200);
    const result = body.result as ToolCallResult | undefined;
    expect(result?.isError).toBeUndefined();
    expect(result?.structuredContent?.rowCount).toBeGreaterThan(0);
    // Stateless server: no session affinity is needed or offered, even across
    // the multi-round-trip flow.
    expect(headers.get('mcp-session-id')).toBeNull();
  });

  it('refuses without re-eliciting when the approval is declined', async () => {
    const minted = await mintApproval();
    const { body } = await mrtrCall(mrtrUrl, {
      arguments: { sql: SOFT_ZONE_SQL },
      requestState: minted.requestState,
      inputResponses: { approval: { action: 'decline' } },
    });
    const result = body.result as ToolCallResult | undefined;
    expect(result?.isError).toBe(true);
    expect(result?.requestState).toBeUndefined();
    expect(toolPayload(result).status).toBe('needs_confirmation');
  });

  it('gates the elicitation on the form capability (structured refusal, no input_required)', async () => {
    const { body } = await rpc(
      mrtrUrl,
      'tools/call',
      { name: 'execute_query', arguments: { sql: SOFT_ZONE_SQL } },
      { clientCapabilities: {} },
    );
    const result = body.result as ToolCallResult | undefined;
    expect(result?.isError).toBe(true);
    expect(result?.requestState).toBeUndefined();
    expect(result?.resultType).not.toBe('input_required');
    expect(toolPayload(result).status).toBe('needs_confirmation');
  });

  it('answers the frozen -32602 for a tampered state', async () => {
    const minted = await mintApproval();
    const state = minted.requestState as string;
    const tampered = state.slice(0, 3) + (state[3] === 'A' ? 'B' : 'A') + state.slice(4);
    expect(tampered).not.toBe(state);
    const { status, body } = await mrtrCall(mrtrUrl, {
      arguments: { sql: SOFT_ZONE_SQL },
      requestState: tampered,
      inputResponses: { approval: { action: 'accept', content: { approve: true } } },
    });
    // Seam errors are JSON-RPC errors on a 200 (unlike the -32020/-32021
    // header ladder, which the HTTP layer answers with 400 before dispatch).
    expect(status).toBe(200);
    expect(body.error?.code).toBe(-32602);
    expect(body.error?.message).toBe('Invalid or expired requestState');
    expect((body.error?.data as { reason?: string } | undefined)?.reason).toBe(
      'invalid_request_state',
    );
  });

  it('refuses a state minted for different SQL (approval_invalid)', async () => {
    // Pin the fixture: the swapped probe is itself soft-zone (a fresh call
    // gets the input_required envelope, not a text payload), so the only
    // reason for the outcome below is the mismatched grant.
    const fresh = await mrtrCall(mrtrUrl, { arguments: { sql: SWAPPED_SQL } });
    expect((fresh.body.result as ToolCallResult | undefined)?.resultType).toBe('input_required');

    const minted = await mintApproval();
    const { body } = await mrtrCall(mrtrUrl, {
      arguments: { sql: SWAPPED_SQL },
      requestState: minted.requestState,
      inputResponses: { approval: { action: 'accept', content: { approve: true } } },
    });
    const result = body.result as ToolCallResult | undefined;
    expect(result?.isError).toBe(true);
    expect(toolPayload(result).status).toBe('approval_invalid');
    expect(result?.structuredContent?.rows).toBeUndefined();
  });

  it('refuses a state echoed without an input response (never re-elicits)', async () => {
    const minted = await mintApproval();
    const { body } = await mrtrCall(mrtrUrl, {
      arguments: { sql: SOFT_ZONE_SQL },
      requestState: minted.requestState,
    });
    const result = body.result as ToolCallResult | undefined;
    expect(result?.isError).toBe(true);
    expect(result?.requestState).toBeUndefined();
    expect(result?.resultType).not.toBe('input_required');
    expect(toolPayload(result).status).toBe('needs_confirmation');
  });

  it('refuses when MRTR is disabled even with elicitation.form declared', async () => {
    const { body } = await mrtrCall(plainUrl, { arguments: { sql: SOFT_ZONE_SQL } });
    const result = body.result as ToolCallResult | undefined;
    expect(result?.isError).toBe(true);
    expect(result?.requestState).toBeUndefined();
    expect(result?.resultType).not.toBe('input_required');
    expect(toolPayload(result).status).toBe('needs_confirmation');
  });

  describe('two replicas sharing only MRTR_HMAC_SECRET (cross-process)', () => {
    const tsxCli = fileURLToPath(new URL('../../node_modules/tsx/dist/cli.mjs', import.meta.url));
    const replicaScript = fileURLToPath(new URL('./helpers/mrtrReplicaChild.ts', import.meta.url));

    let replicaA: ChildProcess;
    let replicaB: ChildProcess;
    let replicaUrlA: string;
    let replicaUrlB: string;

    function spawnReplica(): ChildProcess {
      return spawn(process.execPath, [tsxCli, replicaScript], {
        env: {
          ...process.env,
          DATABASE_URL: connectionString,
          MRTR_HMAC_SECRET: TEST_SECRET,
          LOG_LEVEL: 'error',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    }

    async function waitForPort(child: ChildProcess): Promise<number> {
      const stderrTail: string[] = [];
      child.stderr?.on('data', (chunk: Buffer) => {
        stderrTail.push(chunk.toString('utf8'));
        if (stderrTail.length > 20) {
          stderrTail.shift();
        }
      });
      return await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(
            new Error(`replica did not report a port within 20s; stderr: ${stderrTail.join('')}`),
          );
        }, 20_000);
        let buffer = '';
        child.stdout?.on('data', (chunk: Buffer) => {
          buffer += chunk.toString('utf8');
          const start = buffer.indexOf('{"port"');
          if (start === -1) {
            return;
          }
          const end = buffer.indexOf('\n', start);
          if (end === -1) {
            return;
          }
          clearTimeout(timer);
          try {
            const parsed = JSON.parse(buffer.slice(start, end)) as { port?: unknown };
            if (
              typeof parsed.port === 'number' &&
              Number.isInteger(parsed.port) &&
              parsed.port > 0
            ) {
              resolve(parsed.port);
            } else {
              reject(new Error(`malformed port line: ${buffer.slice(start, end)}`));
            }
          } catch (error) {
            reject(error instanceof Error ? error : new Error(String(error)));
          }
        });
        child.on('exit', (code) => {
          clearTimeout(timer);
          reject(new Error(`replica exited early (code ${code}); stderr: ${stderrTail.join('')}`));
        });
      });
    }

    beforeAll(async () => {
      replicaA = spawnReplica();
      replicaB = spawnReplica();
      const [portA, portB] = await Promise.all([waitForPort(replicaA), waitForPort(replicaB)]);
      replicaUrlA = `http://127.0.0.1:${portA}`;
      replicaUrlB = `http://127.0.0.1:${portB}`;
    });

    afterAll(() => {
      for (const replica of [replicaA, replicaB]) {
        if (replica.exitCode === null && replica.signalCode === null) {
          replica.kill();
        }
      }
    });

    it('completes a flow minted on replica A and retried on replica B', async () => {
      const { status, body } = await mrtrCall(replicaUrlA, {
        arguments: { sql: SOFT_ZONE_SQL },
      });
      expect(status).toBe(200);
      const minted = body.result as ToolCallResult | undefined;
      expect(minted?.resultType).toBe('input_required');
      expect(typeof minted?.requestState).toBe('string');

      const { body: retryBody } = await mrtrCall(replicaUrlB, {
        arguments: { sql: SOFT_ZONE_SQL },
        requestState: minted?.requestState,
        inputResponses: { approval: { action: 'accept', content: { approve: true } } },
      });
      const retried = retryBody.result as ToolCallResult | undefined;
      expect(retried?.isError).toBeUndefined();
      expect(retried?.structuredContent?.rowCount).toBeGreaterThan(0);
    });

    it('rejects a tampered state on a different replica', async () => {
      const { body: mintBody } = await mrtrCall(replicaUrlA, {
        arguments: { sql: SOFT_ZONE_SQL },
      });
      const minted = mintBody.result as ToolCallResult | undefined;
      const state = minted?.requestState;
      if (state === undefined) {
        throw new Error('narrowing guard: replica A must mint a state');
      }
      const tampered = state.slice(0, 3) + (state[3] === 'A' ? 'B' : 'A') + state.slice(4);

      const { status, body } = await mrtrCall(replicaUrlB, {
        arguments: { sql: SOFT_ZONE_SQL },
        requestState: tampered,
        inputResponses: { approval: { action: 'accept', content: { approve: true } } },
      });
      expect(status).toBe(200);
      expect(body.error?.code).toBe(-32602);
      expect(body.error?.message).toBe('Invalid or expired requestState');
    });
  });
});
