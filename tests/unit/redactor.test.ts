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

  it('keeps a payload that fits exactly within max_result_bytes', async () => {
    const deps = { policy, catalog: fakeCatalog(new Map()) };
    const maxBytes = policy.limits.max_result_bytes;
    // One row `{ id: <padding> }`: its JSON is `{"id":"<padding>"}` (padding +
    // 9 bytes) and the `{"rows":[…]}` wrapper adds 11, so the payload is
    // padding + 20 bytes. padding = max - 20 lands exactly on the cap.
    const padding = 'x'.repeat(maxBytes - 20);
    expect(Buffer.byteLength(JSON.stringify({ rows: [{ id: padding }] }), 'utf8')).toBe(maxBytes);
    const result = await redactResult(
      { fields: [{ name: 'id', tableID: 0, columnID: 0 }], rows: [{ id: padding }] },
      deps,
    );
    expect(result.rows).toHaveLength(1);
    expect(result.truncated).toBe(false);
    expect(result.truncation_reason).toBeUndefined();
  });

  it('drops the row when the payload exceeds max_result_bytes by one byte', async () => {
    const deps = { policy, catalog: fakeCatalog(new Map()) };
    const maxBytes = policy.limits.max_result_bytes;
    const padding = 'x'.repeat(maxBytes - 19); // payload = max + 1 byte
    expect(Buffer.byteLength(JSON.stringify({ rows: [{ id: padding }] }), 'utf8')).toBe(
      maxBytes + 1,
    );
    const result = await redactResult(
      { fields: [{ name: 'id', tableID: 0, columnID: 0 }], rows: [{ id: padding }] },
      deps,
    );
    expect(result.rows).toEqual([]);
    expect(result.truncated).toBe(true);
    expect(result.truncation_reason).toBe('byte_cap');
  });

  it('reports byte_cap when both caps apply (byte_cap wins)', async () => {
    const deps = { policy, catalog: fakeCatalog(new Map()) };
    const { max_row_limit, max_result_bytes } = policy.limits;
    // ~69 JSON bytes per row, so max_row_limit rows overflow max_result_bytes:
    // the row cap fires first, then the byte cap drops further.
    const rows = Array.from({ length: max_row_limit + 10 }, () => ({ id: 'y'.repeat(60) }));
    const result = await redactResult(
      { fields: [{ name: 'id', tableID: 0, columnID: 0 }], rows },
      deps,
    );
    expect(result.truncated).toBe(true);
    expect(result.truncation_reason).toBe('byte_cap');
    expect(result.rows.length).toBeLessThan(max_row_limit);
    expect(Buffer.byteLength(JSON.stringify({ rows: result.rows }), 'utf8')).toBeLessThanOrEqual(
      max_result_bytes,
    );
  });

  it('dedupes maskedColumns when the same column appears twice', async () => {
    const tableOid = 16396;
    const columns = new Map<string, CatalogColumn>([
      [`${tableOid}:3`, column(tableOid, 3, 'public', 'users', 'email', 'mask_email')],
    ]);
    const deps = { policy, catalog: fakeCatalog(columns) };
    const result = await redactResult(
      {
        fields: [
          { name: 'email', tableID: tableOid, columnID: 3 },
          { name: 'email_copy', tableID: tableOid, columnID: 3 },
        ],
        rows: [{ email: 'user1@example.com', email_copy: 'user1@example.com' }],
      },
      deps,
    );
    expect(result.maskedColumns).toEqual(['public.users.email']);
    expect(result.rows[0]).toEqual({
      email: 'u***@example.com',
      email_copy: 'u***@example.com',
    });
  });

  it('redacts a redact_full column to [redacted] for string and non-string values', async () => {
    // The shipped policy has no redact_full rule; the fake catalog assigns the
    // strategy directly to exercise it.
    const tableOid = 16396;
    const columns = new Map<string, CatalogColumn>([
      [`${tableOid}:9`, column(tableOid, 9, 'public', 'users', 'ssn_encrypted', 'redact_full')],
      [`${tableOid}:10`, column(tableOid, 10, 'public', 'users', 'secret_hash', 'redact_full')],
    ]);
    const deps = { policy, catalog: fakeCatalog(columns) };
    const result = await redactResult(
      {
        fields: [
          { name: 'ssn_encrypted', tableID: tableOid, columnID: 9 },
          { name: 'secret_hash', tableID: tableOid, columnID: 10 },
        ],
        rows: [{ ssn_encrypted: 'secret-value', secret_hash: 42 }],
      },
      deps,
    );
    expect(result.rows[0]).toEqual({ ssn_encrypted: '[redacted]', secret_hash: '[redacted]' });
  });

  it('passes a null hard_deny value through (panic only on a live value)', async () => {
    const tableOid = 16396;
    const columns = new Map<string, CatalogColumn>([
      [`${tableOid}:7`, column(tableOid, 7, 'public', 'users', 'password_hash', 'hard_deny')],
    ]);
    const deps = { policy, catalog: fakeCatalog(columns) };
    const result = await redactResult(
      {
        fields: [{ name: 'password_hash', tableID: tableOid, columnID: 7 }],
        rows: [{ password_hash: null }],
      },
      deps,
    );
    expect(result.rows[0]?.password_hash).toBeNull();
  });

  it('masks a column named __proto__ without polluting the prototype', async () => {
    const tableOid = 16396;
    const columns = new Map<string, CatalogColumn>([
      [`${tableOid}:3`, column(tableOid, 3, 'public', 'users', 'email', 'mask_email')],
    ]);
    const deps = { policy, catalog: fakeCatalog(columns) };
    // A computed key creates an OWN `__proto__` property (the `__proto__:`
    // literal syntax would set the prototype instead).
    const row: Record<string, unknown> = { ['__proto__']: 'user1@example.com' };
    const result = await redactResult(
      { fields: [{ name: '__proto__', tableID: tableOid, columnID: 3 }], rows: [row] },
      deps,
    );
    const masked = result.rows[0];
    if (masked === undefined) {
      throw new Error('expected a masked row');
    }
    expect(Object.hasOwn(masked, '__proto__')).toBe(true);
    // Read via the descriptor: direct `__proto__` member access is (rightly)
    // lint-flagged, and this column is intentionally tested as a plain key.
    expect(Object.getOwnPropertyDescriptor(masked, '__proto__')?.value).toBe('u***@example.com');
    expect(Object.getPrototypeOf(masked)).toBe(Object.prototype);
  });

  it('masks each PII strategy through an output alias (OID-based, alias-resistant)', async () => {
    const tableOid = 16396;
    const columns = new Map<string, CatalogColumn>([
      [`${tableOid}:3`, column(tableOid, 3, 'public', 'users', 'email', 'mask_email')],
      [`${tableOid}:4`, column(tableOid, 4, 'public', 'users', 'phone', 'mask_phone')],
      [`${tableOid}:5`, column(tableOid, 5, 'public', 'users', 'full_name', 'initials')],
      [`${tableOid}:9`, column(tableOid, 9, 'public', 'users', 'ssn_encrypted', 'redact_full')],
    ]);
    const deps = { policy, catalog: fakeCatalog(columns) };
    // Output column names are arbitrary aliases; masking resolves by OID, so
    // the alias cannot bypass it.
    const result = await redactResult(
      {
        fields: [
          { name: 'c1', tableID: tableOid, columnID: 3 },
          { name: 'c2', tableID: tableOid, columnID: 4 },
          { name: 'c3', tableID: tableOid, columnID: 5 },
          { name: 'c4', tableID: tableOid, columnID: 9 },
        ],
        rows: [{ c1: 'user1@example.com', c2: '+15550001234', c3: 'User One', c4: 'secret' }],
      },
      deps,
    );
    expect(result.rows[0]).toEqual({
      c1: 'u***@example.com',
      c2: '***-***-1234',
      c3: 'U O',
      c4: '[redacted]',
    });
    expect(result.maskedColumns).toEqual([
      'public.users.email',
      'public.users.phone',
      'public.users.full_name',
      'public.users.ssn_encrypted',
    ]);
  });

  it('truncates a row whose nested JSON payload is oversized', async () => {
    const deps = { policy, catalog: fakeCatalog(new Map()) };
    // A jsonb-style nested value serializes into the row's byte cost; once the
    // payload exceeds max_result_bytes the row is dropped (byte_cap).
    const doc = { blob: 'z'.repeat(policy.limits.max_result_bytes), nested: { a: 1 } };
    const result = await redactResult(
      { fields: [{ name: 'doc', tableID: 0, columnID: 0 }], rows: [{ doc }] },
      deps,
    );
    expect(result.rows).toEqual([]);
    expect(result.truncated).toBe(true);
    expect(result.truncation_reason).toBe('byte_cap');
  });
});
