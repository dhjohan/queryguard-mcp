import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Catalog, CatalogColumn } from '../../src/db/catalog.js';
import { redactResult } from '../../src/guard/redactor.js';
import { loadPolicy } from '../../src/policy/schema.js';

const policy = loadPolicy(fileURLToPath(new URL('../../db/policy.yaml', import.meta.url)));

function column(
  tableOid: number,
  attnum: number,
  schema: string,
  table: string,
  name: string,
  piiRule: string | null,
): CatalogColumn {
  return {
    tableOid,
    attnum,
    schema,
    table,
    column: name,
    dataType: 'text',
    nullable: true,
    piiRule,
  };
}

function fakeCatalog(columns: ReadonlyMap<string, CatalogColumn>): Catalog {
  return {
    getSnapshot: async () => ({ loadedAt: new Date(), columns: new Map(), tables: new Map() }),
    refresh: async () => {
      throw new Error('not used');
    },
    getTable: async () => undefined,
    getColumn: async (tableOid: number, attnum: number) => columns.get(`${tableOid}:${attnum}`),
  };
}

describe('Phase 3b — redactor unit suite', () => {
  it('masks email, phone, and full_name through catalog OID resolution', async () => {
    const tableOid = 16396;
    const columns = new Map<string, CatalogColumn>([
      [`${tableOid}:1`, column(tableOid, 1, 'public', 'users', 'id', null)],
      [`${tableOid}:3`, column(tableOid, 3, 'public', 'users', 'email', 'mask_email')],
      [`${tableOid}:4`, column(tableOid, 4, 'public', 'users', 'phone', 'mask_phone')],
      [`${tableOid}:5`, column(tableOid, 5, 'public', 'users', 'full_name', 'initials')],
    ]);
    const deps = { policy, catalog: fakeCatalog(columns) };
    const result = await redactResult(
      {
        fields: [
          { name: 'id', tableID: tableOid, columnID: 1 },
          { name: 'email', tableID: tableOid, columnID: 3 },
          { name: 'phone', tableID: tableOid, columnID: 4 },
          { name: 'full_name', tableID: tableOid, columnID: 5 },
        ],
        rows: [{ id: '1', email: 'user1@example.com', phone: '+15550001', full_name: 'User 1' }],
      },
      deps,
    );
    expect(result.rows[0]).toEqual({
      id: '1',
      email: 'u***@example.com',
      phone: '***-***-0001',
      full_name: 'U 1',
    });
    expect(result.maskedColumns).toEqual([
      'public.users.email',
      'public.users.phone',
      'public.users.full_name',
    ]);
    expect(result.truncated).toBe(false);
    expect(result.truncation_reason).toBeUndefined();
  });

  it('passes null PII values through', async () => {
    const tableOid = 16396;
    const columns = new Map<string, CatalogColumn>([
      [`${tableOid}:3`, column(tableOid, 3, 'public', 'users', 'email', 'mask_email')],
    ]);
    const deps = { policy, catalog: fakeCatalog(columns) };
    const result = await redactResult(
      {
        fields: [{ name: 'email', tableID: tableOid, columnID: 3 }],
        rows: [{ email: null }],
      },
      deps,
    );
    expect(result.rows[0]?.email).toBeNull();
  });

  it('throws a panic error when a hard_deny column still has a value', async () => {
    const tableOid = 16396;
    const columns = new Map<string, CatalogColumn>([
      [`${tableOid}:7`, column(tableOid, 7, 'public', 'users', 'password_hash', 'hard_deny')],
    ]);
    const deps = { policy, catalog: fakeCatalog(columns) };
    await expect(
      redactResult(
        {
          fields: [{ name: 'password_hash', tableID: tableOid, columnID: 7 }],
          rows: [{ password_hash: 'secret' }],
        },
        deps,
      ),
    ).rejects.toMatchObject({ code: 'hard_deny_value_present' });
  });

  it('truncates rows above max_row_limit with reason row_cap', async () => {
    const deps = { policy, catalog: fakeCatalog(new Map()) };
    const rows = Array.from({ length: policy.limits.max_row_limit + 1 }, (_, i) => ({
      id: String(i),
    }));
    const result = await redactResult(
      { fields: [{ name: 'id', tableID: 0, columnID: 0 }], rows },
      deps,
    );
    expect(result.rows).toHaveLength(policy.limits.max_row_limit);
    expect(result.truncated).toBe(true);
    expect(result.truncation_reason).toBe('row_cap');
  });

  it('truncates the payload above max_result_bytes with reason byte_cap', async () => {
    const deps = { policy, catalog: fakeCatalog(new Map()) };
    const rows = [{ id: 'x'.repeat(policy.limits.max_result_bytes + 100) }];
    const result = await redactResult(
      { fields: [{ name: 'id', tableID: 0, columnID: 0 }], rows },
      deps,
    );
    expect(result.rows).toEqual([]);
    expect(result.truncated).toBe(true);
    expect(result.truncation_reason).toBe('byte_cap');
  });
});
