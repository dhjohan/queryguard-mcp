import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import type { PiiRuleResolver } from '../../src/db/catalog.js';
import {
  type BudgetVerdict,
  createPiiRuleResolver,
  evaluateBudgetVerdict,
  findPiiRule,
  loadPolicy,
  PolicyLoadError,
  policySchema,
} from '../../src/policy/schema.js';

const policyPath = fileURLToPath(new URL('../../db/policy.yaml', import.meta.url));

/** Loose shape for mutation-based rejection tests (values are checked by Zod). */
interface LoosePolicy {
  version?: unknown;
  schemas?: Record<string, unknown>;
  limits?: Record<string, unknown>;
  budgets?: Record<string, unknown>;
  pii?: { rules?: Array<Record<string, unknown>> };
  verdict_matrix?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

function shippedPolicyObject(): LoosePolicy {
  const raw: unknown = parseYaml(readFileSync(policyPath, 'utf8'));
  if (typeof raw !== 'object' || raw === null) {
    throw new Error('db/policy.yaml must parse to a mapping');
  }
  return structuredClone(raw) as LoosePolicy;
}

function expectRejected(mutate: (policy: LoosePolicy) => void, fragment: string): void {
  const policy = shippedPolicyObject();
  mutate(policy);
  const result = policySchema.safeParse(policy);
  expect(result.success).toBe(false);
  if (!result.success) {
    const messages = result.error.issues
      .map((issue) => `${issue.path.map(String).join('.')}: ${issue.message}`)
      .join(' | ');
    expect(messages).toContain(fragment);
  }
}

describe('shipped policy file (db/policy.yaml)', () => {
  it('loads and validates', () => {
    const policy = loadPolicy(policyPath);
    expect(policy.version).toBe(1);
    expect(policy.schemas.allowed).toEqual(['public']);
    expect(policy.limits).toEqual({
      default_row_limit: 500,
      max_row_limit: 5000,
      max_result_bytes: 262144,
      statement_timeout_ms: 3000,
    });
    expect(policy.pii.rules).toHaveLength(6);
    expect(policy.verdict_matrix).toHaveLength(6);
  });

  it('ends the verdict matrix with a catch-all ALLOW', () => {
    const policy = loadPolicy(policyPath);
    const last = policy.verdict_matrix.at(-1);
    expect(last?.verdict).toBe('ALLOW');
    expect(Object.keys(last?.when ?? {})).toHaveLength(0);
  });

  it('classifies every seeded hard-secret column as hard_deny', () => {
    // Mirrors the column-level REVOKEs in db/init/02_schema.sql: the two
    // enforcement layers must agree, or the redactor panic guard is moot.
    const policy = loadPolicy(policyPath);
    const hardDeny = policy.pii.rules
      .filter((rule) => rule.strategy === 'hard_deny')
      .map((rule) => `${rule.schema}.${rule.table}.${rule.column}`)
      .sort();
    expect(hardDeny).toEqual([
      'public.api_keys.secret_hash',
      'public.users.password_hash',
      'public.users.ssn_encrypted',
    ]);
  });

  it('marks every PII rule unfilterable (oracle defense)', () => {
    const policy = loadPolicy(policyPath);
    for (const rule of policy.pii.rules) {
      expect(rule.allow_filter).toBe(false);
    }
  });

  it('throws PolicyLoadError for a missing file', () => {
    expect(() => loadPolicy('does-not-exist.yaml')).toThrow(PolicyLoadError);
  });
});

describe('policy schema validation', () => {
  it('accepts the shipped policy object', () => {
    expect(policySchema.safeParse(shippedPolicyObject()).success).toBe(true);
  });

  it('rejects unknown top-level keys (typos must not pass silently)', () => {
    expectRejected((policy) => {
      policy.max_row_limits = 10;
    }, 'Unrecognized key');
  });

  it('rejects soft budgets at or above hard budgets', () => {
    expectRejected((policy) => {
      const budgets = policy.budgets ?? {};
      budgets.soft_total_cost = budgets.hard_total_cost;
      policy.budgets = budgets;
    }, 'soft_total_cost');
    expectRejected((policy) => {
      const budgets = policy.budgets ?? {};
      budgets.soft_rows = Number(budgets.hard_rows) + 1;
      policy.budgets = budgets;
    }, 'soft_rows');
  });

  it('rejects default_row_limit above max_row_limit', () => {
    expectRejected((policy) => {
      const limits = policy.limits ?? {};
      limits.default_row_limit = Number(limits.max_row_limit) + 1;
      policy.limits = limits;
    }, 'default_row_limit');
  });

  it('rejects non-positive limits', () => {
    expectRejected((policy) => {
      policy.limits = { ...(policy.limits ?? {}), max_result_bytes: 0 };
    }, 'max_result_bytes');
  });

  it('rejects filterable PII rules', () => {
    expectRejected((policy) => {
      const rules = policy.pii?.rules ?? [];
      rules[0] = { ...rules[0], allow_filter: true };
      policy.pii = { rules };
    }, 'allow_filter');
  });

  it('rejects unknown masking strategies', () => {
    expectRejected((policy) => {
      const rules = policy.pii?.rules ?? [];
      rules[0] = { ...rules[0], strategy: 'redact_mostly' };
      policy.pii = { rules };
    }, 'strategy');
  });

  it('rejects uppercase identifiers (silent match failures)', () => {
    expectRejected((policy) => {
      const rules = policy.pii?.rules ?? [];
      rules[0] = { ...rules[0], table: 'Users' };
      policy.pii = { rules };
    }, 'table');
  });

  it('rejects duplicate PII rules for the same column', () => {
    expectRejected((policy) => {
      const rules = policy.pii?.rules ?? [];
      policy.pii = { rules: [...rules, { ...(rules[0] ?? {}) }] };
    }, 'duplicate PII rule');
  });

  it('rejects an empty allowed-schema list', () => {
    expectRejected((policy) => {
      policy.schemas = { allowed: [] };
    }, 'allowed');
  });

  it('rejects a verdict matrix without a catch-all', () => {
    expectRejected((policy) => {
      policy.verdict_matrix = (policy.verdict_matrix ?? []).slice(0, -1);
    }, 'catch-all');
  });

  it('rejects an empty verdict matrix', () => {
    expectRejected((policy) => {
      policy.verdict_matrix = [];
    }, 'verdict_matrix');
  });

  it('rejects unknown zone tokens in the matrix', () => {
    expectRejected((policy) => {
      policy.verdict_matrix = [
        { verdict: 'DENY', when: { total_cost: 'over_clouds' } },
        { verdict: 'ALLOW', when: {} },
      ];
    }, 'total_cost');
  });

  it('rejects a mid-list catch-all (empty `when` on a non-final rule)', () => {
    expectRejected((policy) => {
      policy.verdict_matrix = [
        { verdict: 'ALLOW', when: {} },
        { verdict: 'DENY', when: { total_cost: 'over_hard' } },
        { verdict: 'ALLOW', when: {} },
      ];
    }, 'only the final');
  });

  it('rejects an unsupported policy version', () => {
    expectRejected((policy) => {
      policy.version = 2;
    }, 'version');
  });
});

describe('PII resolver (catalog injection contract)', () => {
  it('is structurally a catalog PiiRuleResolver', () => {
    const policy = loadPolicy(policyPath);
    const resolver: PiiRuleResolver = createPiiRuleResolver(policy);
    expect(typeof resolver).toBe('function');
  });

  it('maps classified columns to their strategy name', () => {
    const resolver = createPiiRuleResolver(loadPolicy(policyPath));
    expect(resolver({ schema: 'public', table: 'users', column: 'email' })).toBe('mask_email');
    expect(resolver({ schema: 'public', table: 'users', column: 'phone' })).toBe('mask_phone');
    expect(resolver({ schema: 'public', table: 'users', column: 'full_name' })).toBe('initials');
    expect(resolver({ schema: 'public', table: 'users', column: 'password_hash' })).toBe(
      'hard_deny',
    );
    expect(resolver({ schema: 'public', table: 'api_keys', column: 'secret_hash' })).toBe(
      'hard_deny',
    );
  });

  it('returns null for operational and unknown columns', () => {
    const resolver = createPiiRuleResolver(loadPolicy(policyPath));
    expect(resolver({ schema: 'public', table: 'orders', column: 'total_cents' })).toBeNull();
    expect(resolver({ schema: 'public', table: 'users', column: 'nope' })).toBeNull();
    // Rules are schema-exact: a same-named column in another schema is not
    // classified (and the AST layer restricts references to allowed schemas).
    expect(resolver({ schema: 'other', table: 'users', column: 'email' })).toBeNull();
  });

  it('findPiiRule returns the full rule or undefined', () => {
    const policy = loadPolicy(policyPath);
    expect(
      findPiiRule(policy, { schema: 'public', table: 'users', column: 'email' }),
    ).toMatchObject({
      schema: 'public',
      table: 'users',
      column: 'email',
      strategy: 'mask_email',
      allow_filter: false,
    });
    expect(
      findPiiRule(policy, { schema: 'public', table: 'orders', column: 'id' }),
    ).toBeUndefined();
  });
});

describe('verdict matrix evaluation', () => {
  const policy = loadPolicy(policyPath);
  const verdict = (totalCost: number, rows: number, seqScanRows: number): BudgetVerdict =>
    evaluateBudgetVerdict({ totalCost, rows, seqScanRows }, policy);

  it('allows queries under all soft thresholds', () => {
    expect(verdict(1_000, 500, 0)).toBe('ALLOW');
  });

  it('treats values exactly at soft/block thresholds as under (<=)', () => {
    // shipped budgets: soft_total_cost 5000, soft_rows 100000, block 100000
    expect(verdict(5_000, 100_000, 100_000)).toBe('ALLOW');
  });

  it('confirms over-soft cost and rows, up to the hard caps', () => {
    expect(verdict(5_001, 500, 0)).toBe('NEEDS_CONFIRMATION');
    expect(verdict(5_000, 100_001, 0)).toBe('NEEDS_CONFIRMATION');
    expect(verdict(50_000, 500, 0)).toBe('NEEDS_CONFIRMATION'); // cost === hard → over_soft
    expect(verdict(500, 1_000_000, 0)).toBe('NEEDS_CONFIRMATION'); // rows === hard
  });

  it('denies over-hard cost, over-hard rows, and blocked seq scans', () => {
    expect(verdict(50_001, 500, 0)).toBe('DENY');
    expect(verdict(500, 1_000_001, 0)).toBe('DENY');
    expect(verdict(500, 500, 100_001)).toBe('DENY');
  });

  it('gives DENY precedence over NEEDS_CONFIRMATION (first match wins)', () => {
    // cost over soft alone would confirm; rows over hard must still deny.
    expect(verdict(6_000, 1_000_001, 0)).toBe('DENY');
    // over-soft cost + blocked seq scan → deny, not confirm.
    expect(verdict(6_000, 500, 150_000)).toBe('DENY');
  });

  it('maps every zone combination per ARCHITECTURE §7', () => {
    const { soft_total_cost, hard_total_cost, soft_rows, hard_rows, block_seq_scan_over_rows } =
      policy.budgets;
    const costProbes = {
      under_soft: soft_total_cost,
      over_soft: Math.floor((soft_total_cost + hard_total_cost) / 2),
      over_hard: hard_total_cost + 1,
    };
    const rowsProbes = {
      under_soft: soft_rows,
      over_soft: Math.floor((soft_rows + hard_rows) / 2),
      over_hard: hard_rows + 1,
    };
    const seqProbes = {
      under_block: block_seq_scan_over_rows,
      over_block: block_seq_scan_over_rows + 1,
    };
    for (const [costZone, cost] of Object.entries(costProbes)) {
      for (const [rowsZone, rows] of Object.entries(rowsProbes)) {
        for (const [seqZone, seqScanRows] of Object.entries(seqProbes)) {
          const expected: BudgetVerdict =
            costZone === 'over_hard' || rowsZone === 'over_hard' || seqZone === 'over_block'
              ? 'DENY'
              : costZone === 'over_soft' || rowsZone === 'over_soft'
                ? 'NEEDS_CONFIRMATION'
                : 'ALLOW';
          expect(
            evaluateBudgetVerdict({ totalCost: cost, rows, seqScanRows }, policy),
            `cost=${costZone} rows=${rowsZone} seq=${seqZone}`,
          ).toBe(expected);
        }
      }
    }
  });
});
