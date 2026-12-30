import { McpServer, ResourceNotFoundError, ResourceTemplate } from '@modelcontextprotocol/server';
import type { Pool } from 'pg'; // TYPE-ONLY — never import pg at runtime in src/mcp/
import { z } from 'zod';
import type { Catalog, CatalogTable } from '../db/catalog.js';
import { runExecutePipeline, runExplainPipeline } from '../guard/queryPipeline.js';
import { findPiiRule, type Policy } from '../policy/schema.js';
import { type MrtrRequestState, mrtrServerOptions } from './requestState.js';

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

  server.registerResource(
    'schema-catalog',
    'schema://catalog',
    {
      title: 'Database Schema Catalog',
      description: 'Allowlisted tables and views with row estimates, sizes, and PII counts.',
      mimeType: 'application/json',
      cacheHint: cacheHintPublic,
    },
    async (uri) => {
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
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: 'application/json',
            text: JSON.stringify({ tables }),
          },
        ],
      };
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
    },
    async (uri, variables) => {
      const rawName = typeof variables.name === 'string' ? variables.name : '';
      const parsed = parseQualifiedTableName(rawName, policy.schemas.allowed);
      if (parsed === undefined || isTableDenied(parsed.schema, parsed.table, policy)) {
        throw new ResourceNotFoundError(uri.href);
      }
      const table = await catalog.getTable(parsed.schema, parsed.table);
      if (table === undefined) {
        throw new ResourceNotFoundError(uri.href);
      }
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: 'application/json',
            text: JSON.stringify(formatTableMetadata(table, policy)),
          },
        ],
      };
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
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: 'application/json',
          text: JSON.stringify(buildPolicySummary(policy)),
        },
      ],
    }),
  );
}

const scalarParamSchema = z.union([z.string(), z.number(), z.boolean(), z.null()]);

const readOnlyAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

function registerTools(server: McpServer, deps: QueryguardServerDeps): void {
  const { catalog, policy } = deps;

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
    },
    async ({ table }) => {
      const parsed = parseQualifiedTableName(table, policy.schemas.allowed);
      if (parsed === undefined) {
        return {
          ...jsonToolText({
            error: 'invalid_table',
            message: `Table must be in an allowed schema (${policy.schemas.allowed.join(', ')}).`,
          }),
          isError: true,
        };
      }
      if (isTableDenied(parsed.schema, parsed.table, policy)) {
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
        return {
          ...jsonToolText({
            error: 'table_not_found',
            message: `Table "${parsed.schema}.${parsed.table}" was not found. Read schema://catalog for available tables.`,
          }),
          isError: true,
        };
      }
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
    },
    async ({ sql, params }) => {
      const outcome = await runExplainPipeline(sql, deps, params);
      if (outcome.status !== 'ok') {
        return {
          ...jsonToolText(outcome),
          isError: true,
        };
      }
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
    },
    async ({ sql, params }) => {
      const outcome = await runExecutePipeline(sql, deps, params);
      if (outcome.status !== 'complete') {
        return {
          ...jsonToolText(outcome),
          isError: true,
        };
      }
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
