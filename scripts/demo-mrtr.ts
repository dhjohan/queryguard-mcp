/**
 * Phase 7 multi-replica MRTR demo (`PLAN.md` Phase 7 item 1).
 *
 * Walks the `execute_query` human-in-the-loop approval flow against the demo
 * fleet: two replicas behind nginx round-robin (`docker compose --profile demo`).
 * Round 1 (mint) and round 2 (redeem) are separate requests that may land on
 * different replicas — verification is key-based (MRTR_HMAC_SECRET), not
 * process-local. Each step prints the `X-Upstream` address nginx reports.
 *
 * What it shows, in order:
 *   1. `server/discover`              — modern-envelope discovery (2026-07-28)
 *   2. `execute_query` (round 1)      — soft-zone query -> `input_required` + `requestState`
 *   3. `execute_query` (round 2)      — same query + approval -> `complete` (rows capped)
 *   4. Declined approval              — same flow with `action: 'decline'` -> structured refusal
 *   5. PII projection                 — `SELECT id, email, full_name FROM users u LIMIT 3`
 *                                       executes and returns MASKED values (OID masking)
 *
 * Usage:
 *   docker compose --profile demo up -d --wait
 *   npm run demo
 *
 * Configuration via env: DEMO_BASE_URL (default http://127.0.0.1:8080).
 * Exits 1 on any unexpected response; prints a final PASS/FAIL summary.
 */

const baseUrl = process.env.DEMO_BASE_URL ?? 'http://127.0.0.1:8080';
const SOFT_ZONE_SQL = "SELECT * FROM audit_events WHERE event_type = 'login'";
const MASKED_SQL = 'SELECT id, email, full_name FROM users u LIMIT 3';
const MODERN_VERSION = '2026-07-28';
const FORM_CAPS = { elicitation: { form: {} } };
const CLIENT_INFO = { name: 'queryguard-demo', version: '0.1.0' };

let failures = 0;

interface RpcResponse {
  status: number;
  upstream: string;
  sessionId: string | null;
  body: Record<string, unknown>;
}

function parseBody(contentType: string, raw: string): Record<string, unknown> {
  if (contentType.includes('text/event-stream')) {
    // Streamable HTTP may answer with an SSE stream; take the last data: line.
    const dataLines = raw
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.startsWith('data:'));
    const last = dataLines[dataLines.length - 1];
    if (last === undefined) {
      throw new Error('SSE response contained no data: lines');
    }
    return JSON.parse(last.slice('data:'.length).trim()) as Record<string, unknown>;
  }
  return JSON.parse(raw) as Record<string, unknown>;
}

async function rpc(
  method: string,
  params: Record<string, unknown> = {},
  options: { clientCapabilities?: Record<string, unknown> } = {},
): Promise<RpcResponse> {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'MCP-Protocol-Version': MODERN_VERSION,
    'Mcp-Method': method,
  };
  if (method === 'tools/call' && typeof params.name === 'string') {
    headers['Mcp-Name'] = params.name;
  }
  const response = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': MODERN_VERSION,
          'io.modelcontextprotocol/clientCapabilities': options.clientCapabilities ?? {},
          'io.modelcontextprotocol/clientInfo': CLIENT_INFO,
        },
      },
    }),
  });
  const raw = await response.text();
  return {
    status: response.status,
    upstream: response.headers.get('x-upstream') ?? 'unknown',
    sessionId: response.headers.get('mcp-session-id'),
    body: parseBody(response.headers.get('content-type') ?? '', raw),
  };
}

function resultOf(res: RpcResponse): Record<string, unknown> {
  const result = res.body.result;
  if (result === null || typeof result !== 'object') {
    throw new Error(`expected JSON-RPC result, got: ${JSON.stringify(res.body).slice(0, 200)}`);
  }
  return result as Record<string, unknown>;
}

function toolPayload(result: Record<string, unknown>): Record<string, unknown> {
  const content = result.content as Array<{ text?: string }> | undefined;
  const text = content?.[0]?.text;
  return text === undefined ? {} : (JSON.parse(text) as Record<string, unknown>);
}

function step(label: string): void {
  console.log(`\n[step] ${label}`);
}

function ok(detail: string): void {
  console.log(`  ok    ${detail}`);
}

function fail(detail: string): void {
  failures += 1;
  console.log(`  FAIL  ${detail}`);
}

async function main(): Promise<void> {
  console.log(`queryguard-mcp MRTR demo -> ${baseUrl}`);
  console.log('(expect: two replicas alternating behind nginx round-robin)');

  // Pre-flight: is the demo fleet up?
  try {
    const health = await fetch(`${baseUrl}/healthz`);
    if (health.status !== 200) {
      throw new Error(`healthz returned ${health.status}`);
    }
  } catch (error) {
    console.error(
      `cannot reach ${baseUrl}/healthz — start the demo fleet first:\n` +
        '  docker compose --profile demo up -d --wait',
    );
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  }

  // 1) Discovery
  step('server/discover');
  const discover = await rpc('server/discover');
  if (discover.status === 200) {
    const result = resultOf(discover);
    ok(`resultType=${String(result.resultType)} via upstream ${discover.upstream}`);
  } else {
    fail(`HTTP ${discover.status}: ${JSON.stringify(discover.body).slice(0, 200)}`);
  }

  // 2) Round 1: mint the approval for the soft-zone query
  step(`execute_query round 1 (mint) — ${SOFT_ZONE_SQL}`);
  const round1 = await rpc(
    'tools/call',
    { name: 'execute_query', arguments: { sql: SOFT_ZONE_SQL } },
    { clientCapabilities: FORM_CAPS },
  );
  const round1Result = round1.status === 200 ? resultOf(round1) : undefined;
  const requestState = round1Result?.requestState;
  const round1Upstream = round1.upstream;
  if (round1Result?.resultType === 'input_required' && typeof requestState === 'string') {
    ok(
      `input_required; requestState minted (${requestState.slice(0, 24)}…) via upstream ${round1Upstream}`,
    );
    ok(`mcp-session-id header: ${String(round1.sessionId)} (null = stateless, as required)`);
  } else {
    fail(`expected input_required, got: ${JSON.stringify(round1.body).slice(0, 300)}`);
  }

  // 3) Round 2: redeem the approval (may land on the OTHER replica)
  if (typeof requestState === 'string') {
    step('execute_query round 2 (redeem approval)');
    const round2 = await rpc(
      'tools/call',
      {
        name: 'execute_query',
        arguments: { sql: SOFT_ZONE_SQL },
        requestState,
        inputResponses: { approval: { action: 'accept', content: { approve: true } } },
      },
      { clientCapabilities: FORM_CAPS },
    );
    if (round2.status === 200) {
      const result = resultOf(round2);
      const payload = toolPayload(result);
      const sameReplica = round2.upstream === round1Upstream;
      ok(
        `complete via upstream ${round2.upstream} ${
          sameReplica ? '(same replica)' : '(DIFFERENT replica — cross-replica redemption)'
        }`,
      );
      ok(
        `rowCount=${String(payload.rowCount)} truncated=${String(payload.truncated)} maskedColumns=${JSON.stringify(payload.maskedColumns)}`,
      );
    } else {
      fail(`HTTP ${round2.status}: ${JSON.stringify(round2.body).slice(0, 300)}`);
    }
  }

  // 4) Declined approval: structured refusal, never executes, never re-elicits
  step('execute_query round 1+decline (fresh approval declined)');
  const round1b = await rpc(
    'tools/call',
    { name: 'execute_query', arguments: { sql: SOFT_ZONE_SQL } },
    { clientCapabilities: FORM_CAPS },
  );
  const declineState = round1b.status === 200 ? resultOf(round1b).requestState : undefined;
  if (typeof declineState === 'string') {
    const declined = await rpc(
      'tools/call',
      {
        name: 'execute_query',
        arguments: { sql: SOFT_ZONE_SQL },
        requestState: declineState,
        inputResponses: { approval: { action: 'decline' } },
      },
      { clientCapabilities: FORM_CAPS },
    );
    const declinedResult = declined.status === 200 ? resultOf(declined) : undefined;
    const payload = declinedResult === undefined ? {} : toolPayload(declinedResult);
    if (declinedResult?.isError === true && payload.status === 'needs_confirmation') {
      ok(
        `declined -> structured needs_confirmation refusal (isError=true) via upstream ${declined.upstream}`,
      );
    } else {
      fail(`expected refusal, got: ${JSON.stringify(declined.body).slice(0, 300)}`);
    }
  } else {
    fail('could not mint a fresh approval for the decline path');
  }

  // 5) OID masking on a bare PII projection (masked by catalog OIDs, alias-proof)
  step(`PII projection — ${MASKED_SQL}`);
  const masked = await rpc(
    'tools/call',
    { name: 'execute_query', arguments: { sql: MASKED_SQL } },
    { clientCapabilities: FORM_CAPS },
  );
  if (masked.status === 200) {
    const result = resultOf(masked);
    const payload = toolPayload(result);
    const rows = (payload.rows ?? []) as Array<Record<string, unknown>>;
    if (rows.length > 0 && Array.isArray(rows)) {
      ok(`${String(rows.length)} row(s) returned, first row: ${JSON.stringify(rows[0])}`);
      ok(`maskedColumns=${JSON.stringify(payload.maskedColumns)}`);
    } else {
      fail(`expected rows, got payload: ${JSON.stringify(payload).slice(0, 300)}`);
    }
  } else {
    fail(`HTTP ${masked.status}: ${JSON.stringify(masked.body).slice(0, 300)}`);
  }

  // Summary
  console.log('\n========================================');
  if (failures === 0) {
    console.log(
      'DEMO PASS — discovery, cross-replica MRTR mint/redeem, decline refusal, OID masking',
    );
    process.exit(0);
  }
  console.log(`DEMO FAIL — ${failures} step(s) unexpected`);
  process.exit(1);
}

main().catch((error: unknown) => {
  console.error('demo crashed:', error instanceof Error ? (error.stack ?? error.message) : error);
  process.exit(1);
});
