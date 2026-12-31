import {
  acceptedContent,
  CLIENT_CAPABILITIES_META_KEY,
  type InputRequiredResult,
  inputRequired,
  McpServer,
  ResourceNotFoundError,
  ResourceTemplate,
  requireScopes,
  type ServerContext,
} from '@modelcontextprotocol/server';
import type { Pool } from 'pg'; // TYPE-ONLY — never import pg at runtime in src/mcp/
import { z } from 'zod';
import { readAuthScopes, readAuthSubject } from '../auth/context.js';
import type { Catalog, CatalogTable } from '../db/catalog.js';
import {
  type ExecutePipelineOutcome,
  runExecutePipeline,
  runExplainPipeline,
} from '../guard/queryPipeline.js';
import { type AuditFields, emitAudit } from '../observability/audit.js';
import { type Metrics, metrics } from '../observability/metrics.js';
import { findPiiRule, type Policy } from '../policy/schema.js';
import {
  isMrtrApprovalPayload,
  type MrtrApprovalPayload,
  type MrtrRequestState,
  mrtrServerOptions,
} from './requestState.js';

/**
 * Stateless MCP server factory (`PLAN.md` Phase 4).
 *
 * Called once per HTTP request by `createMcpHandler` (`legacy: 'reject'`).
 * Holds no per-client session state between calls. Dependencies are injected
 * from the composition root (`src/index.ts` or tests).
 */

export interface QueryguardServerDeps {
  pool: Pool;
  policy: Policy;
  catalog: Catalog;
  /** MRTR request-state codec (`PLAN.md` Phase 5); absent = MRTR disabled. */
  mrtr?: MrtrRequestState;
  /**
   * Metrics registry for the tool/resource call counters (Phase 6c).
   * Defaults to the process-wide `metrics` singleton; tests inject a fresh
   * registry so `/metrics` output is asserted in isolation.
   */
  metrics?: Metrics;
}

const SERVER_NAME = 'queryguard-mcp';
const SERVER_VERSION = '0.1.0';
const METADATA_CACHE_TTL_MS = 60_000;

const SERVER_INSTRUCTIONS = [
  'Read-only PostgreSQL access protected by an AST firewall, EXPLAIN cost budgets, and OID-based PII masking.',
  'Read schema://catalog or call inspect_table before writing SQL.',
  'Always pass a single plain SELECT query (never EXPLAIN, DDL, DML, or stacked statements).',
  'Columns marked allow_filter: false cannot be used in WHERE, GROUP BY, ORDER BY, DISTINCT, JOIN predicates, or expressions.',
  'Use explain_query to inspect query plans, costs, and index hints before calling execute_query on large tables.',
].join(' ');

const cacheHintPublic = {
  ttlMs: METADATA_CACHE_TTL_MS,
  cacheScope: 'public' as const,
};

/** Closed-set extras for the audit record; `sub` and `durationMs` are filled in here. */
type AuditExtras = Partial<
  Pick<
    AuditFields,
    | 'sqlFingerprint'
    | 'tables'
    | 'astVerdict'
    | 'explainCost'
    | 'budgetVerdict'
    | 'maskedColumns'
    | 'rowCount'
    | 'mrtrUsed'
  >
>;

/**
 * One metrics increment + one audit record per completed call (Phase 6c).
 * `verdict` on the `queryguard_requests_total` series doubles as the audit
 * `outcome` - both come from small closed sets, so label cardinality stays
 * bounded. `sub` is the verified principal or `anon`.
 */
function finishCall(
  registry: Metrics,
  ctx: ServerContext | undefined,
  startedAt: number,
  method: string,
  tool: string,
  outcome: string,
  extras: AuditExtras = {},
): void {
  registry.requestsTotal(tool, outcome);
  emitAudit({
    ...extras,
    method,
    tool,
    outcome,
    mrtrUsed: extras.mrtrUsed ?? false,
    sub: ctx === undefined ? undefined : readAuthSubject(ctx),
    durationMs: performance.now() - startedAt,
  });
}

function formatTableMetadata(table: CatalogTable, policy: Policy) {
  return {
    schema: table.schema,
    table: table.table,
    kind: table.kind,
    estimatedRows: table.reltuples,
    sizeBytes: table.sizeBytes,
    columns: table.columns.map((column) => {
      const piiRule = findPiiRule(policy, {
        schema: column.schema,
        table: column.table,
        column: column.column,
      });
      return {
        name: column.column,
        dataType: column.dataType,
        nullable: column.nullable,
        piiStrategy: piiRule?.strategy ?? null,
        filterable: piiRule === undefined,
      };
    }),
    indexes: table.indexes.map((index) => ({
      name: index.name,
      columns: index.columns,
      unique: index.unique,
    })),
  };
}

function parseQualifiedTableName(
  rawName: string,
  allowedSchemas: readonly string[],
): { schema: string; table: string } | undefined {
  const trimmed = rawName.trim();
  if (trimmed === '') {
    return undefined;
  }
  const parts = trimmed.split('.');
  if (parts.length === 1) {
    const table = parts[0];
    if (table === undefined || table === '') {
      return undefined;
    }
    const defaultSchema = allowedSchemas[0] ?? 'public';
    return { schema: defaultSchema, table };
  }
  if (parts.length === 2) {
    const [schema, table] = parts;
    if (
      schema === undefined ||
      table === undefined ||
      schema === '' ||
      table === '' ||
      !allowedSchemas.includes(schema)
    ) {
      return undefined;
    }
    return { schema, table };
  }
  return undefined;
}

function isTableDenied(schema: string, table: string, policy: Policy): boolean {
  return (
    policy.tables.denied.includes(table) || policy.tables.denied.includes(`${schema}.${table}`)
  );
}

function buildPolicySummary(policy: Policy) {
  return {
    version: policy.version,
    allowedSchemas: policy.schemas.allowed,
    deniedTables: policy.tables.denied,
    limits: policy.limits,
    budgets: policy.budgets,
    deniedFunctions: policy.functions.denied,
    piiRules: policy.pii.rules.map((rule) => ({
      schema: rule.schema,
      table: rule.table,
      column: rule.column,
      strategy: rule.strategy,
      allowFilter: rule.allow_filter,
    })),
    verdictMatrix: policy.verdict_matrix,
  };
}

function jsonToolText(payload: unknown): { content: [{ type: 'text'; text: string }] } {
  return { content: [{ type: 'text', text: JSON.stringify(payload) }] };
}

function registerResources(server: McpServer, deps: QueryguardServerDeps): void {
  const { catalog, policy } = deps;
  const registry = deps.metrics ?? metrics;

  server.registerResource(
    'schema-catalog',
    'schema://catalog',
    {
      title: 'Database Schema Catalog',
      description: 'Allowlisted tables and views with row estimates, sizes, and PII counts.',
      mimeType: 'application/json',
      cacheHint: cacheHintPublic,
      scopeChallenge: requireScopes('schema:read'),
    },
    async (uri, ctx) => {
      const startedAt = performance.now();
      try {
        const snapshot = await catalog.getSnapshot();
        const tables = [...snapshot.tables.values()]
          .filter(
            (table) =>
              policy.schemas.allowed.includes(table.schema) &&
              !isTableDenied(table.schema, table.table, policy),
          )
          .sort((a, b) => `${a.schema}.${a.table}`.localeCompare(`${b.schema}.${b.table}`))
          .map((table) => ({
            schema: table.schema,
            table: table.table,
            kind: table.kind,
            estimatedRows: table.reltuples,
            sizeBytes: table.sizeBytes,
            columnCount: table.columns.length,
            indexCount: table.indexes.length,
            piiColumnCount: table.columns.filter((col) => col.piiRule !== null).length,
          }));
        finishCall(registry, ctx, startedAt, 'resources/read', 'schema-catalog', 'ok');
        return {
          contents: [
            {
              uri: uri.href,
              mimeType: 'application/json',
              text: JSON.stringify({ tables }),
            },
          ],
        };
      } catch (error) {
        finishCall(registry, ctx, startedAt, 'resources/read', 'schema-catalog', 'error');
        throw error;
      }
    },
  );

  server.registerResource(
    'schema-table',
    new ResourceTemplate('schema://tables/{name}', {
      list: async () => {
        const snapshot = await catalog.getSnapshot();
        const resources = [...snapshot.tables.values()]
          .filter(
            (table) =>
              policy.schemas.allowed.includes(table.schema) &&
              !isTableDenied(table.schema, table.table, policy),
          )
          .sort((a, b) => `${a.schema}.${a.table}`.localeCompare(`${b.schema}.${b.table}`))
          .map((table) => ({
            uri: `schema://tables/${table.table}`,
            name: `${table.schema}.${table.table}`,
            mimeType: 'application/json',
          }));
        return { resources };
      },
    }),
    {
      title: 'Table Metadata',
      description: 'Column types, nullability, PII masking rules, and indexes for one table.',
      mimeType: 'application/json',
      cacheHint: cacheHintPublic,
      scopeChallenge: requireScopes('schema:read'),
    },
    async (uri, variables, ctx) => {
      const startedAt = performance.now();
      try {
        const rawName = typeof variables.name === 'string' ? variables.name : '';
        const parsed = parseQualifiedTableName(rawName, policy.schemas.allowed);
        if (parsed === undefined || isTableDenied(parsed.schema, parsed.table, policy)) {
          finishCall(registry, ctx, startedAt, 'resources/read', 'schema-table', 'not_found');
          throw new ResourceNotFoundError(uri.href);
        }
        const table = await catalog.getTable(parsed.schema, parsed.table);
        if (table === undefined) {
          finishCall(registry, ctx, startedAt, 'resources/read', 'schema-table', 'not_found');
          throw new ResourceNotFoundError(uri.href);
        }
        finishCall(registry, ctx, startedAt, 'resources/read', 'schema-table', 'ok');
        return {
          contents: [
            {
              uri: uri.href,
              mimeType: 'application/json',
              text: JSON.stringify(formatTableMetadata(table, policy)),
            },
          ],
        };
      } catch (error) {
        if (error instanceof ResourceNotFoundError) {
          throw error;
        }
        finishCall(registry, ctx, startedAt, 'resources/read', 'schema-table', 'error');
        throw error;
      }
    },
  );

  server.registerResource(
    'policy-summary',
    'policy://summary',
    {
      title: 'Guard Policy Summary',
      description: 'Active schema allowlist, row/byte limits, EXPLAIN cost budgets, and PII rules.',
      mimeType: 'application/json',
      cacheHint: cacheHintPublic,
      scopeChallenge: requireScopes('schema:read'),
    },
    async (uri, ctx) => {
      const startedAt = performance.now();
      try {
        finishCall(registry, ctx, startedAt, 'resources/read', 'policy-summary', 'ok');
        return {
          contents: [
            {
              uri: uri.href,
              mimeType: 'application/json',
              text: JSON.stringify(buildPolicySummary(policy)),
            },
          ],
        };
      } catch (error) {
        finishCall(registry, ctx, startedAt, 'resources/read', 'policy-summary', 'error');
        throw error;
      }
    },
  );
}

const scalarParamSchema = z.union([z.string(), z.number(), z.boolean(), z.null()]);

const readOnlyAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

/** Phase 6a step-up scope required to approve an over-budget query. */
const APPROVAL_SCOPE = 'query:approve_expensive';

/**
 * True when auth is enabled and the token lacks the `query:approve_expensive`
 * step-up scope. Auth-disabled principals (no authInfo) keep the existing
 * behavior - enforcement for them is the HTTP edge's job, not this handler's.
 */
function lacksApprovalScope(ctx: ServerContext): boolean {
  const scopes = readAuthScopes(ctx);
  return scopes !== undefined && !scopes.includes(APPROVAL_SCOPE);
}

/** Structured refusal for the missing step-up scope (never executes, never re-elicits). */
function insufficientScopePayload(): Record<string, unknown> {
  return {
    error: 'insufficient_scope',
    message: 'Approving an over-budget query requires the query:approve_expensive scope.',
    required_scope: APPROVAL_SCOPE,
    hint: 'Narrow the query, inspect the plan with explain_query, or retry with a token that carries query:approve_expensive.',
  };
}

/** Key of the one embedded approval request in `inputRequests`. */
const APPROVAL_REQUEST_KEY = 'approval';

/**
 * The approval form the client renders — a single flat boolean, the shape the
 * elicitation wire schema supports. Passed as a Standard Schema (zod) so the
 * SDK's `inputRequired.elicit` converts it, and the same schema re-validates
 * the untrusted round-2 response via `acceptedContent`.
 */
const approvalSchema = z.object({
  approve: z
    .boolean()
    .describe('Approve executing this query despite exceeding soft cost budgets.'),
});

/**
 * `PLAN.md` Phase 5 item 2 gate, deliberately stricter than the SDK seam
 * (which accepts a bare `elicitation: {}` as form support): emit
 * `inputRequests` only when the request's own envelope declares the
 * form-elicitation capability, so a form-less client gets the structured
 * refusal instead of a protocol `-32021`.
 */
function elicitationFormDeclared(ctx: ServerContext): boolean {
  const envelope = ctx.mcpReq.envelope as Readonly<Record<string, unknown>> | undefined;
  const capabilities = envelope?.[CLIENT_CAPABILITIES_META_KEY];
  if (typeof capabilities !== 'object' || capabilities === null) {
    return false;
  }
  const elicitation = (capabilities as { elicitation?: unknown }).elicitation;
  if (typeof elicitation !== 'object' || elicitation === null) {
    return false;
  }
  return (elicitation as { form?: unknown }).form !== undefined;
}

/**
 * Mints the approval state and builds the `input_required` return value with
 * an embedded form elicitation. The payload carries only non-sensitive fields
 * (exact-SQL SHA-256 fingerprint, enforced row limit, mint timestamp) and
 * reuses the pipeline's own fingerprint, so the round-2 comparison is exact
 * by construction.
 */
async function requestApproval(
  outcome: Extract<ExecutePipelineOutcome, { status: 'needs_confirmation' }>,
  ctx: ServerContext,
  mrtr: MrtrRequestState,
): Promise<InputRequiredResult> {
  const requestState = await mrtr.codec.mint(
    {
      v: 1,
      sql_sha256: outcome.sqlFingerprint,
      limit: outcome.enforcedLimit,
      minted_at: new Date().toISOString(),
    },
    ctx,
  );
  return inputRequired({
    requestState,
    inputRequests: {
      [APPROVAL_REQUEST_KEY]: inputRequired.elicit({
        message:
          'This query exceeds soft cost budgets (verdict NEEDS_CONFIRMATION). ' +
          'Approve to execute it once, or narrow the query / inspect the plan with explain_query.',
        requestedSchema: approvalSchema,
      }),
    },
  });
}

function registerTools(server: McpServer, deps: QueryguardServerDeps): void {
  const { catalog, policy } = deps;
  const registry = deps.metrics ?? metrics;

  // Deterministic registration order (spec 2026-07-28 cache stability).
  server.registerTool(
    'inspect_table',
    {
      title: 'Inspect Table',
      description:
        'Return column definitions, types, PII masking rules, filterability, row estimates, and indexes for an allowlisted table.',
      inputSchema: z.object({
        table: z.string().min(1).max(128).describe('Table name (e.g. "users" or "public.users").'),
      }),
      annotations: readOnlyAnnotations,
      scopeChallenge: requireScopes('schema:read'),
    },
    async ({ table }, ctx) => {
      const startedAt = performance.now();
      const parsed = parseQualifiedTableName(table, policy.schemas.allowed);
      if (parsed === undefined) {
        finishCall(registry, ctx, startedAt, 'tools/call', 'inspect_table', 'invalid_table');
        return {
          ...jsonToolText({
            error: 'invalid_table',
            message: `Table must be in an allowed schema (${policy.schemas.allowed.join(', ')}).`,
          }),
          isError: true,
        };
      }
      if (isTableDenied(parsed.schema, parsed.table, policy)) {
        finishCall(registry, ctx, startedAt, 'tools/call', 'inspect_table', 'table_denied');
        return {
          ...jsonToolText({
            error: 'table_denied',
            message: `Table "${parsed.schema}.${parsed.table}" is denied by policy.`,
          }),
          isError: true,
        };
      }
      const metadata = await catalog.getTable(parsed.schema, parsed.table);
      if (metadata === undefined) {
        finishCall(registry, ctx, startedAt, 'tools/call', 'inspect_table', 'table_not_found');
        return {
          ...jsonToolText({
            error: 'table_not_found',
            message: `Table "${parsed.schema}.${parsed.table}" was not found. Read schema://catalog for available tables.`,
          }),
          isError: true,
        };
      }
      finishCall(registry, ctx, startedAt, 'tools/call', 'inspect_table', 'complete');
      const payload = formatTableMetadata(metadata, policy);
      return {
        ...jsonToolText(payload),
        structuredContent: payload,
      };
    },
  );

  server.registerTool(
    'explain_query',
    {
      title: 'Explain Query',
      description:
        'Validate a SELECT query against the AST firewall and run EXPLAIN (FORMAT JSON) to report cost metrics, budget verdict, Seq Scans, and missing-index hints without executing the query.',
      inputSchema: z.object({
        sql: z.string().min(1).max(16_384).describe('Single read-only SELECT statement.'),
        params: z
          .array(scalarParamSchema)
          .max(50)
          .optional()
          .describe('Optional positional bind parameters ($1, $2, ...).'),
      }),
      annotations: readOnlyAnnotations,
      scopeChallenge: requireScopes('query:explain'),
    },
    async ({ sql, params }, ctx) => {
      const startedAt = performance.now();
      const outcome = await runExplainPipeline(sql, deps, params);
      if (outcome.status === 'ast_denied') {
        registry.astBlock(outcome.rule);
        finishCall(registry, ctx, startedAt, 'tools/call', 'explain_query', 'ast_denied', {
          sqlFingerprint: outcome.sqlFingerprint,
          tables: outcome.tables,
          astVerdict: 'deny',
        });
        return {
          ...jsonToolText(outcome),
          isError: true,
        };
      }
      if (outcome.status === 'preflight_error') {
        finishCall(registry, ctx, startedAt, 'tools/call', 'explain_query', 'preflight_error', {
          sqlFingerprint: outcome.sqlFingerprint,
          tables: outcome.tables,
          astVerdict: 'allow',
        });
        return {
          ...jsonToolText(outcome),
          isError: true,
        };
      }
      registry.observeExplainCost(outcome.explain.metrics.totalCost);
      finishCall(registry, ctx, startedAt, 'tools/call', 'explain_query', 'ok', {
        sqlFingerprint: outcome.sqlFingerprint,
        tables: outcome.tables,
        astVerdict: 'allow',
        explainCost: outcome.explain.metrics.totalCost,
        budgetVerdict: outcome.explain.verdict,
      });
      return {
        ...jsonToolText(outcome),
        structuredContent: outcome,
      };
    },
  );

  server.registerTool(
    'execute_query',
    {
      title: 'Execute Query',
      description:
        'Execute a single read-only SELECT statement through the full guard pipeline (AST firewall, EXPLAIN cost budget, read-only cursor cap, and catalog OID PII masking).',
      inputSchema: z.object({
        sql: z.string().min(1).max(16_384).describe('Single read-only SELECT statement.'),
        params: z
          .array(scalarParamSchema)
          .max(50)
          .optional()
          .describe('Optional positional bind parameters ($1, $2, ...).'),
      }),
      annotations: readOnlyAnnotations,
      scopeChallenge: requireScopes('query:execute'),
    },
    async ({ sql, params }, ctx) => {
      const startedAt = performance.now();
      // Round 2+: the HMAC verify seam (mrtrServerOptions) has already
      // decoded any echoed state before this handler runs — requestState()
      // returns the codec's payload when MRTR is enabled, the raw
      // attacker-controlled string when it is not, and undefined when the
      // request carried none.
      const verified = ctx.mcpReq.requestState<MrtrApprovalPayload>();
      // Phase 6a step-up: presenting an approval requires the
      // query:approve_expensive scope - refuse before acting on it.
      const stepUp = lacksApprovalScope(ctx);
      if (stepUp && verified !== undefined) {
        registry.mrtr('insufficient_scope');
        finishCall(registry, ctx, startedAt, 'tools/call', 'execute_query', 'insufficient_scope', {
          mrtrUsed: true,
        });
        return {
          ...jsonToolText(insufficientScopePayload()),
          isError: true,
        };
      }
      // The bare elicitation response is untrusted; acceptedContent validates
      // it against the same schema we requested. Only an explicit accept with
      // approve: true produces a grant.
      const payload = isMrtrApprovalPayload(verified) ? verified : undefined;
      const approvalResponse =
        payload !== undefined
          ? acceptedContent(ctx.mcpReq.inputResponses, APPROVAL_REQUEST_KEY, approvalSchema)
          : undefined;
      const declined = approvalResponse !== undefined && approvalResponse.approve === false;
      const grant =
        payload !== undefined && approvalResponse?.approve === true
          ? { approved: { sqlSha256: payload.sql_sha256, limit: payload.limit } }
          : undefined;

      const outcome = await runExecutePipeline(sql, deps, params, grant);

      if (outcome.status === 'needs_confirmation') {
        const explainCost = outcome.explainSummary.metrics.totalCost;
        registry.observeExplainCost(explainCost);
        // Phase 6a step-up: without query:approve_expensive the over-budget
        // path is a structured refusal - never executes, never re-elicits.
        if (stepUp) {
          registry.mrtr('insufficient_scope');
          finishCall(
            registry,
            ctx,
            startedAt,
            'tools/call',
            'execute_query',
            'insufficient_scope',
            {
              sqlFingerprint: outcome.sqlFingerprint,
              tables: outcome.tables,
              astVerdict: 'allow',
              explainCost,
              budgetVerdict: 'NEEDS_CONFIRMATION',
              mrtrUsed: true,
            },
          );
          return {
            ...jsonToolText(insufficientScopePayload()),
            isError: true,
          };
        }
        // A presented-but-unauthorized state (declined or absent response, or
        // a malformed payload) must never re-elicit - refuse so the client
        // restarts the flow explicitly (no approval loop). A form-less client
        // or disabled MRTR gets the structured refusal too (PLAN item 2).
        if (verified !== undefined || deps.mrtr === undefined || !elicitationFormDeclared(ctx)) {
          if (verified !== undefined) {
            registry.mrtr(declined ? 'rejected' : 'invalid');
          }
          finishCall(
            registry,
            ctx,
            startedAt,
            'tools/call',
            'execute_query',
            'needs_confirmation',
            {
              sqlFingerprint: outcome.sqlFingerprint,
              tables: outcome.tables,
              astVerdict: 'allow',
              explainCost,
              budgetVerdict: 'NEEDS_CONFIRMATION',
              mrtrUsed: verified !== undefined,
            },
          );
          return {
            ...jsonToolText(outcome),
            isError: true,
          };
        }
        registry.mrtr('elicited');
        finishCall(registry, ctx, startedAt, 'tools/call', 'execute_query', 'input_required', {
          sqlFingerprint: outcome.sqlFingerprint,
          tables: outcome.tables,
          astVerdict: 'allow',
          explainCost,
          budgetVerdict: 'NEEDS_CONFIRMATION',
          mrtrUsed: true,
        });
        return requestApproval(outcome, ctx, deps.mrtr);
      }
      if (outcome.status === 'ast_denied') {
        registry.astBlock(outcome.rule);
        finishCall(registry, ctx, startedAt, 'tools/call', 'execute_query', 'ast_denied', {
          sqlFingerprint: outcome.sqlFingerprint,
          tables: outcome.tables,
          astVerdict: 'deny',
        });
        return {
          ...jsonToolText(outcome),
          isError: true,
        };
      }
      if (outcome.status === 'budget_denied') {
        const explainCost = outcome.explainSummary.metrics.totalCost;
        registry.observeExplainCost(explainCost);
        finishCall(registry, ctx, startedAt, 'tools/call', 'execute_query', 'budget_denied', {
          sqlFingerprint: outcome.sqlFingerprint,
          tables: outcome.tables,
          astVerdict: 'allow',
          explainCost,
          budgetVerdict: 'DENY',
        });
        return {
          ...jsonToolText(outcome),
          isError: true,
        };
      }
      if (outcome.status === 'approval_invalid') {
        registry.mrtr('invalid');
        finishCall(registry, ctx, startedAt, 'tools/call', 'execute_query', 'approval_invalid', {
          sqlFingerprint: outcome.sqlFingerprint,
          tables: outcome.tables,
          astVerdict: 'allow',
          budgetVerdict: 'NEEDS_CONFIRMATION',
          mrtrUsed: true,
        });
        return {
          ...jsonToolText(outcome),
          isError: true,
        };
      }
      if (outcome.status === 'error') {
        finishCall(registry, ctx, startedAt, 'tools/call', 'execute_query', 'error', {
          sqlFingerprint: outcome.sqlFingerprint,
          tables: outcome.tables,
          astVerdict: 'allow',
        });
        return {
          ...jsonToolText(outcome),
          isError: true,
        };
      }
      const explainCost = outcome.explainSummary.metrics.totalCost;
      registry.observeExplainCost(explainCost);
      // The granted approval was consumed only when the pipeline actually
      // chose to execute an over-budget query.
      const approvalUsed =
        grant !== undefined && outcome.explainSummary.verdict === 'NEEDS_CONFIRMATION';
      if (approvalUsed) {
        registry.mrtr('approved');
      }
      finishCall(registry, ctx, startedAt, 'tools/call', 'execute_query', 'complete', {
        sqlFingerprint: outcome.sqlFingerprint,
        tables: outcome.tables,
        astVerdict: 'allow',
        explainCost,
        budgetVerdict: outcome.explainSummary.verdict,
        maskedColumns: outcome.maskedColumns,
        rowCount: outcome.rowCount,
        mrtrUsed: approvalUsed,
      });
      return {
        ...jsonToolText(outcome),
        structuredContent: outcome,
      };
    },
  );
}

/**
 * Builds a fresh `McpServer` instance for one serving unit (one HTTP request
 * under the stateless 2026-07-28 pattern). When `deps` is omitted (e.g. unit
 * smoke test without a database), returns a minimal discoverable server with
 * no DB-backed tools or resources registered.
 */
export function createQueryguardServer(deps?: QueryguardServerDeps): McpServer {
  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      instructions: SERVER_INSTRUCTIONS,
      cacheHints: {
        'server/discover': cacheHintPublic,
        'tools/list': cacheHintPublic,
        'resources/list': cacheHintPublic,
        'resources/read': cacheHintPublic,
      },
      // Inert when `mrtr` is absent ({}); wires the HMAC verify seam and
      // disables the 2025-era legacy shim otherwise (`PLAN.md` Phase 5).
      ...mrtrServerOptions(deps?.mrtr),
    },
  );
  if (deps !== undefined) {
    registerResources(server, deps);
    registerTools(server, deps);
  }
  return server;
}
