import { describe, expect, it } from 'vitest';
import { createMetrics } from '../../src/observability/metrics.js';

/**
 * Phase 6c unit suite: the zero-dependency Prometheus registry. Asserts the
 * exact text exposition shape (HELP/TYPE lines, sorted deterministic
 * series), the cumulative histogram buckets, label escaping, and the
 * unknown-cost guard. No I/O - render() is a pure function of the counters.
 */

describe('Phase 6c - metrics registry', () => {
  it('renders only the series that were observed, deterministically', () => {
    const metrics = createMetrics();
    expect(metrics.render()).toBe(
      [
        '# HELP queryguard_requests_total MCP tool/resource calls by tool and verdict.',
        '# TYPE queryguard_requests_total counter',
        '# HELP queryguard_explain_cost EXPLAIN (FORMAT JSON) total cost observed before execution (upper-bound plan cost).',
        '# TYPE queryguard_explain_cost histogram',
        'queryguard_explain_cost_bucket{le="100"} 0',
        'queryguard_explain_cost_bucket{le="500"} 0',
        'queryguard_explain_cost_bucket{le="1000"} 0',
        'queryguard_explain_cost_bucket{le="2500"} 0',
        'queryguard_explain_cost_bucket{le="5000"} 0',
        'queryguard_explain_cost_bucket{le="10000"} 0',
        'queryguard_explain_cost_bucket{le="25000"} 0',
        'queryguard_explain_cost_bucket{le="50000"} 0',
        'queryguard_explain_cost_bucket{le="100000"} 0',
        'queryguard_explain_cost_bucket{le="+Inf"} 0',
        'queryguard_explain_cost_sum 0',
        'queryguard_explain_cost_count 0',
        '# HELP queryguard_ast_blocks_total Queries refused by the AST firewall, by rule.',
        '# TYPE queryguard_ast_blocks_total counter',
        '# HELP queryguard_mrtr_total MRTR input_required flow outcomes.',
        '# TYPE queryguard_mrtr_total counter',
        '',
      ].join('\n'),
    );
  });

  it('increments requests_total by tool and verdict, sorted by label key', () => {
    const metrics = createMetrics();
    metrics.requestsTotal('execute_query', 'complete');
    metrics.requestsTotal('execute_query', 'complete');
    metrics.requestsTotal('explain_query', 'ok');
    metrics.requestsTotal('execute_query', 'ast_denied');
    const rendered = metrics.render();
    expect(rendered).toContain(
      'queryguard_requests_total{tool="execute_query",verdict="ast_denied"} 1',
    );
    expect(rendered).toContain(
      'queryguard_requests_total{tool="execute_query",verdict="complete"} 2',
    );
    expect(rendered).toContain('queryguard_requests_total{tool="explain_query",verdict="ok"} 1');
    expect(rendered.indexOf('tool="execute_query",verdict="ast_denied"')).toBeLessThan(
      rendered.indexOf('tool="execute_query",verdict="complete"'),
    );
  });

  it('observes explain cost into cumulative buckets', () => {
    const metrics = createMetrics();
    metrics.observeExplainCost(80);
    metrics.observeExplainCost(750);
    metrics.observeExplainCost(12_000);
    const rendered = metrics.render();
    expect(rendered).toContain('queryguard_explain_cost_bucket{le="100"} 1');
    expect(rendered).toContain('queryguard_explain_cost_bucket{le="500"} 1');
    expect(rendered).toContain('queryguard_explain_cost_bucket{le="1000"} 2');
    expect(rendered).toContain('queryguard_explain_cost_bucket{le="10000"} 2');
    expect(rendered).toContain('queryguard_explain_cost_bucket{le="25000"} 3');
    expect(rendered).toContain('queryguard_explain_cost_bucket{le="+Inf"} 3');
    expect(rendered).toContain('queryguard_explain_cost_sum 12830');
    expect(rendered).toContain('queryguard_explain_cost_count 3');
  });

  it('ignores non-finite and negative costs (never emits NaN/Inf)', () => {
    const metrics = createMetrics();
    metrics.observeExplainCost(Number.NaN);
    metrics.observeExplainCost(Number.POSITIVE_INFINITY);
    metrics.observeExplainCost(-1);
    const rendered = metrics.render();
    expect(rendered).toContain('queryguard_explain_cost_sum 0');
    expect(rendered).toContain('queryguard_explain_cost_count 0');
  });

  it('counts AST blocks and MRTR outcomes', () => {
    const metrics = createMetrics();
    metrics.astBlock('multi_statement');
    metrics.astBlock('multi_statement');
    metrics.astBlock('denied_function');
    metrics.mrtr('elicited');
    metrics.mrtr('approved');
    const rendered = metrics.render();
    expect(rendered).toContain('queryguard_ast_blocks_total{rule="multi_statement"} 2');
    expect(rendered).toContain('queryguard_ast_blocks_total{rule="denied_function"} 1');
    expect(rendered).toContain('queryguard_mrtr_total{outcome="approved"} 1');
    expect(rendered).toContain('queryguard_mrtr_total{outcome="elicited"} 1');
  });

  it('escapes label values defensively', () => {
    const metrics = createMetrics();
    metrics.requestsTotal('tool"with\\bad\nchars', 'ok');
    const rendered = metrics.render();
    expect(rendered).toContain('tool="tool\\"with\\\\bad\\nchars"');
    expect(rendered).not.toContain('tool"with');
  });
});
