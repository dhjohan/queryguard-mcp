import type { Pool } from 'pg';

export type CatalogRelationKind =
  'table' | 'view' | 'materialized_view' | 'partitioned_table' | 'foreign_table';

export interface PiiRuleContext {
  schema: string;
  table: string;
  column: string;
}

/**
 * Maps a column to its policy PII rule name. The catalog deliberately treats
 * the rule as an opaque string: `src/db` must not import `src/policy`.
 */
export type PiiRuleResolver = (column: PiiRuleContext) => string | null;

export interface CatalogColumn {
  tableOid: number;
  attnum: number;
  schema: string;
  table: string;
  column: string;
  dataType: string;
  nullable: boolean;
  piiRule: string | null;
}

export interface CatalogIndex {
  name: string;
  columns: string[];
  unique: boolean;
}

export interface CatalogTable {
  oid: number;
  schema: string;
  table: string;
  kind: CatalogRelationKind;
  reltuples: number;
  sizeBytes: number;
  columns: CatalogColumn[];
  indexes: CatalogIndex[];
}

export interface CatalogSnapshot {
  loadedAt: Date;
  /** Keys are opaque; use `getColumn` instead. */
  columns: ReadonlyMap<string, CatalogColumn>;
  /** Keys are opaque; use `getTable` instead. */
  tables: ReadonlyMap<string, CatalogTable>;
}

export interface CatalogOptions {
  /** How long a snapshot is served before a reload. Defaults to 60s. */
  ttlMs?: number;
  resolvePiiRule?: PiiRuleResolver;
}

export interface Catalog {
  getSnapshot: () => Promise<CatalogSnapshot>;
  refresh: () => Promise<CatalogSnapshot>;
  getTable: (schema: string, table: string) => Promise<CatalogTable | undefined>;
  getColumn: (tableOid: number, attnum: number) => Promise<CatalogColumn | undefined>;
}

interface ColumnRow {
  table_oid: number | string;
  relkind: string;
  schema: string;
  table: string;
  reltuples: number | string;
  size_bytes: number | string | null;
  attnum: number | string;
  column: string;
  data_type: string;
  nullable: boolean;
}

interface IndexRow {
  schema: string;
  table: string;
  index: string;
  is_unique: boolean;
  columns: string[] | null;
}

const COLUMNS_SQL = `
  SELECT
    c.oid AS table_oid,
    c.relkind,
    n.nspname AS schema,
    c.relname AS table,
    c.reltuples::bigint AS reltuples,
    CASE
      WHEN c.relkind IN ('r', 'm', 'p', 'f') THEN pg_total_relation_size(c.oid)::bigint
      ELSE 0::bigint
    END AS size_bytes,
    a.attnum,
    a.attname AS column,
    format_type(a.atttypid, a.atttypmod) AS data_type,
    NOT a.attnotnull AS nullable
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_attribute a ON a.attrelid = c.oid
  WHERE c.relkind IN ('r', 'v', 'm', 'p', 'f')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_%'
    AND a.attnum > 0
    AND NOT a.attisdropped
  ORDER BY n.nspname, c.relname, a.attnum
`;

const INDEXES_SQL = `
  SELECT
    n.nspname AS schema,
    t.relname AS table,
    i.relname AS index,
    ix.indisunique AS is_unique,
    array_agg(
      COALESCE(a.attname, pg_get_indexdef(ix.indexrelid, k.ord::int, true))
      ORDER BY k.ord
    )::text[] AS columns
  FROM pg_index ix
  JOIN pg_class i ON i.oid = ix.indexrelid
  JOIN pg_class t ON t.oid = ix.indrelid
  JOIN pg_namespace n ON n.oid = t.relnamespace
  JOIN LATERAL unnest(ix.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
  LEFT JOIN pg_attribute a
    ON a.attrelid = t.oid AND a.attnum = k.attnum AND NOT a.attisdropped
  WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname NOT LIKE 'pg_%'
    AND ix.indisvalid
  GROUP BY n.nspname, t.relname, i.relname, ix.indisunique
  ORDER BY n.nspname, t.relname, i.relname
`;

const columnKey = (tableOid: number, attnum: number): string => `${tableOid}:${attnum}`;
const tableKey = (schema: string, table: string): string => JSON.stringify([schema, table]);

function toRelationKind(relkind: string): CatalogRelationKind {
  switch (relkind) {
    case 'v':
      return 'view';
    case 'm':
      return 'materialized_view';
    case 'p':
      return 'partitioned_table';
    case 'f':
      return 'foreign_table';
    default:
      return 'table';
  }
}

async function loadSnapshot(pool: Pool, resolvePiiRule: PiiRuleResolver): Promise<CatalogSnapshot> {
  const [columnResult, indexResult] = await Promise.all([
    pool.query<ColumnRow>(COLUMNS_SQL),
    pool.query<IndexRow>(INDEXES_SQL),
  ]);

  const tables = new Map<string, CatalogTable>();
  const columns = new Map<string, CatalogColumn>();

  for (const row of columnResult.rows) {
    const tableOid = Number(row.table_oid);
    const key = tableKey(row.schema, row.table);
    let table = tables.get(key);
    if (!table) {
      table = {
        oid: tableOid,
        schema: row.schema,
        table: row.table,
        kind: toRelationKind(row.relkind),
        reltuples: Number(row.reltuples),
        sizeBytes: row.size_bytes === null ? 0 : Number(row.size_bytes),
        columns: [],
        indexes: [],
      };
      tables.set(key, table);
    }
    const column: CatalogColumn = {
      tableOid,
      attnum: Number(row.attnum),
      schema: row.schema,
      table: row.table,
      column: row.column,
      dataType: row.data_type,
      nullable: row.nullable,
      piiRule: resolvePiiRule({ schema: row.schema, table: row.table, column: row.column }),
    };
    table.columns.push(column);
    columns.set(columnKey(tableOid, column.attnum), column);
  }

  for (const row of indexResult.rows) {
    const table = tables.get(tableKey(row.schema, row.table));
    if (!table) {
      continue;
    }
    table.indexes.push({
      name: row.index,
      columns: row.columns ?? [],
      unique: row.is_unique,
    });
  }

  return { loadedAt: new Date(), columns, tables };
}

/**
 * Catalog store with a TTL snapshot and in-flight coalescing. Concurrent
 * reads share one refresh; a failed refresh leaves the previous snapshot in
 * place so callers keep serving stale-but-valid metadata.
 */
export function createCatalog(pool: Pool, options: CatalogOptions = {}): Catalog {
  const ttlMs = options.ttlMs ?? 60_000;
  const resolvePiiRule = options.resolvePiiRule ?? (() => null);
  let snapshot: CatalogSnapshot | undefined;
  let loadedAtMs = 0;
  let inflight: Promise<CatalogSnapshot> | undefined;

  const refresh = async (): Promise<CatalogSnapshot> => {
    const next = await loadSnapshot(pool, resolvePiiRule);
    snapshot = next;
    loadedAtMs = Date.now();
    return next;
  };

  const getSnapshot = async (): Promise<CatalogSnapshot> => {
    if (snapshot && Date.now() - loadedAtMs < ttlMs) {
      return snapshot;
    }
    if (inflight) {
      return inflight;
    }
    const pending = refresh().finally(() => {
      inflight = undefined;
    });
    inflight = pending;
    return pending;
  };

  return {
    getSnapshot,
    refresh,
    getTable: async (schema, table) => (await getSnapshot()).tables.get(tableKey(schema, table)),
    getColumn: async (tableOid, attnum) =>
      (await getSnapshot()).columns.get(columnKey(tableOid, attnum)),
  };
}
