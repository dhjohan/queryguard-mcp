/**
 * Zero-dependency Prometheus metrics (Phase 6c, text format 0.0.4).
 *
 * Deliberately hand-rolled and tiny: four fixed, low-cardinality series
 * (no SQL, no user input, no unbounded label values). The process-wide
 * `metrics` singleton is what the SQL pipeline and the tool callbacks
 * increment; the HTTP layer serves `/metrics` (token-gated) from the same
 * instance or an injected one. Rendering is deterministic (sorted series)
 * so scrapes diff cleanly.
 *
 * Never label with anything user-controlled - tool names and verdicts come
 * from closed sets, `rule` is an AST firewall code, `outcome` is a fixed
 * enum. Label values are escaped defensively regardless.
 */

export type MrtrOutcome = 'elicited' | 'approved' | 'rejected' | 'invalid' | 'insufficient_scope';

export interface Metrics {
  /** `queryguard_requests_total{tool,verdict}` - one per completed tool/resource call. */
  requestsTotal(tool: string, verdict: string): void;
  /** `queryguard_explain_cost` - EXPLAIN `totalCost` observed before execution. */
  observeExplainCost(cost: number): void;
  /** `queryguard_ast_blocks_total{rule}` - one per AST-firewall refusal. */
  astBlock(rule: string): void;
  /** `queryguard_mrtr_total{outcome}` - MRTR flow outcomes. */
  mrtr(outcome: MrtrOutcome): void;
  /** Renders the text exposition format (0.0.4). */
  render(): string;
}

const EXPLAIN_BUCKETS = [100, 500, 1000, 2500, 5000, 10000, 25000, 50000, 100000] as const;
const EXPLAIN_COST_HELP =
  'EXPLAIN (FORMAT JSON) total cost observed before execution (upper-bound plan cost).';

function escapeLabelValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

function formatLabels(pairs: ReadonlyArray<readonly [string, string]>): string {
  const inner = pairs.map(([name, value]) => `${name}="${escapeLabelValue(value)}"`).join(',');
  return `{${inner}}`;
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function createMetrics(): Metrics {
  // queryguard_requests_total{tool,verdict}
  const requests = new Map<string, number>();
  // queryguard_ast_blocks_total{rule}
  const astBlocks = new Map<string, number>();
  // queryguard_mrtr_total{outcome}
  const mrtrOutcomes = new Map<string, number>();
  // queryguard_explain_cost histogram
  const bucketCounts = new Array<number>(EXPLAIN_BUCKETS.length + 1).fill(0);
  let explainSum = 0;
  let explainCount = 0;

  const inc = (map: Map<string, number>, key: string): void => {
    map.set(key, (map.get(key) ?? 0) + 1);
  };
  const sortedEntries = (map: Map<string, number>): Array<[string, number]> =>
    [...map.entries()].sort(([a], [b]) => compareStrings(a, b));

  return {
    requestsTotal: (tool, verdict) => inc(requests, JSON.stringify([tool, verdict])),
    observeExplainCost: (cost) => {
      if (!Number.isFinite(cost) || cost < 0) {
        return;
      }
      for (let i = 0; i < EXPLAIN_BUCKETS.length; i += 1) {
        if (cost <= (EXPLAIN_BUCKETS[i] as number)) {
          bucketCounts[i] = (bucketCounts[i] as number) + 1;
        }
      }
      bucketCounts[EXPLAIN_BUCKETS.length] = (bucketCounts[EXPLAIN_BUCKETS.length] as number) + 1;
      explainSum += cost;
      explainCount += 1;
    },
    astBlock: (rule) => inc(astBlocks, rule),
    mrtr: (outcome) => inc(mrtrOutcomes, outcome),
    render: () => {
      const lines: string[] = [];
      lines.push('# HELP queryguard_requests_total MCP tool/resource calls by tool and verdict.');
      lines.push('# TYPE queryguard_requests_total counter');
      for (const [key, value] of sortedEntries(requests)) {
        const [tool, verdict] = JSON.parse(key) as [string, string];
        lines.push(
          `queryguard_requests_total${formatLabels([
            ['tool', tool],
            ['verdict', verdict],
          ])} ${value}`,
        );
      }
      lines.push(`# HELP queryguard_explain_cost ${EXPLAIN_COST_HELP}`);
      lines.push('# TYPE queryguard_explain_cost histogram');
      for (let i = 0; i < EXPLAIN_BUCKETS.length; i += 1) {
        lines.push(
          `queryguard_explain_cost_bucket${formatLabels([['le', String(EXPLAIN_BUCKETS[i])]])} ${bucketCounts[i] as number}`,
        );
      }
      lines.push(
        `queryguard_explain_cost_bucket${formatLabels([['le', '+Inf']])} ${bucketCounts[EXPLAIN_BUCKETS.length] as number}`,
      );
      lines.push(`queryguard_explain_cost_sum ${explainSum}`);
      lines.push(`queryguard_explain_cost_count ${explainCount}`);
      lines.push(
        '# HELP queryguard_ast_blocks_total Queries refused by the AST firewall, by rule.',
      );
      lines.push('# TYPE queryguard_ast_blocks_total counter');
      for (const [rule, value] of sortedEntries(astBlocks)) {
        lines.push(`queryguard_ast_blocks_total${formatLabels([['rule', rule]])} ${value}`);
      }
      lines.push('# HELP queryguard_mrtr_total MRTR input_required flow outcomes.');
      lines.push('# TYPE queryguard_mrtr_total counter');
      for (const [outcome, value] of sortedEntries(mrtrOutcomes)) {
        lines.push(`queryguard_mrtr_total${formatLabels([['outcome', outcome]])} ${value}`);
      }
      return `${lines.join('\n')}\n`;
    },
  };
}

/** Process-wide default instance (mirrors the logger singleton). */
export const metrics: Metrics = createMetrics();
