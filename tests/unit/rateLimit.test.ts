import { describe, expect, it } from 'vitest';
import { normalizeRateLimitToolKey, TokenBucketRateLimiter } from '../../src/auth/rateLimit.js';

/**
 * Phase 6b unit suite: the token-bucket math (burst, refill, retry-after),
 * the per-tool override table, the principal+tool key structure, and the
 * bounded-LRU eviction that caps memory growth. The clock is injected, so
 * every assertion is deterministic.
 */

/** A hand-cranked clock: `now()` returns the current tick (milliseconds). */
function makeClock(start = 0): { now: () => number; tick: (ms: number) => void } {
  let current = start;
  return {
    now: () => current,
    tick: (ms: number) => {
      current += ms;
    },
  };
}

describe('Phase 6b - normalizeRateLimitToolKey', () => {
  it('maps allowlisted tools/call names to themselves', () => {
    for (const name of ['inspect_table', 'explain_query', 'execute_query']) {
      expect(normalizeRateLimitToolKey('tools/call', { name })).toBe(name);
    }
  });

  it('maps unknown tool names to other', () => {
    expect(normalizeRateLimitToolKey('tools/call', { name: 'delete_everything' })).toBe('other');
    expect(normalizeRateLimitToolKey('tools/call', {})).toBe('other');
    expect(normalizeRateLimitToolKey('tools/call', undefined)).toBe('other');
  });

  it('maps allowlisted resources/read URIs (exact and tables-prefix)', () => {
    expect(normalizeRateLimitToolKey('resources/read', { uri: 'schema://catalog' })).toBe(
      'schema://catalog',
    );
    expect(normalizeRateLimitToolKey('resources/read', { uri: 'policy://summary' })).toBe(
      'policy://summary',
    );
    expect(normalizeRateLimitToolKey('resources/read', { uri: 'schema://tables/users' })).toBe(
      'schema://tables/*',
    );
    expect(normalizeRateLimitToolKey('resources/read', { uri: 'schema://tables/' })).toBe(
      'schema://tables/*',
    );
  });

  it('maps unknown URIs and other methods to other', () => {
    expect(normalizeRateLimitToolKey('resources/read', { uri: 'file:///etc/passwd' })).toBe(
      'other',
    );
    expect(normalizeRateLimitToolKey('resources/read', {})).toBe('other');
    expect(normalizeRateLimitToolKey('server/discover', {})).toBe('other');
    expect(normalizeRateLimitToolKey('notifications/initialized', undefined)).toBe('other');
  });

  it('ignores non-string names/URIs', () => {
    expect(normalizeRateLimitToolKey('tools/call', { name: 42 })).toBe('other');
    expect(normalizeRateLimitToolKey('resources/read', { uri: ['x'] })).toBe('other');
    expect(normalizeRateLimitToolKey('tools/call', 'name')).toBe('other');
  });
});

describe('Phase 6b - TokenBucketRateLimiter', () => {
  it('allows up to capacity burst, then refuses with a retry-after', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({ now: clock.now });
    for (let i = 0; i < 30; i += 1) {
      const decision = limiter.check('alice', 'inspect_table');
      expect(decision.allowed).toBe(true);
    }
    const refused = limiter.check('alice', 'inspect_table');
    expect(refused.allowed).toBe(false);
    expect(refused.retryAfterSeconds).toBe(1);
  });

  it('applies the execute_query override (10 burst, slower refill)', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({ now: clock.now });
    for (let i = 0; i < 10; i += 1) {
      expect(limiter.check('alice', 'execute_query').allowed).toBe(true);
    }
    const refused = limiter.check('alice', 'execute_query');
    expect(refused.allowed).toBe(false);
    expect(refused.retryAfterSeconds).toBe(1);
    // And explain_query has its own, more generous, override.
    clock.tick(60_000); // let both buckets refill fully
    for (let i = 0; i < 20; i += 1) {
      expect(limiter.check('alice', 'explain_query').allowed).toBe(true);
    }
    expect(limiter.check('alice', 'explain_query').allowed).toBe(false);
  });

  it('refills lazily with elapsed wall time', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({ now: clock.now });
    for (let i = 0; i < 30; i += 1) {
      limiter.check('alice', 'inspect_table');
    }
    expect(limiter.check('alice', 'inspect_table').allowed).toBe(false);
    clock.tick(1000); // 5 tokens refilled (default rate)
    for (let i = 0; i < 5; i += 1) {
      expect(limiter.check('alice', 'inspect_table').allowed).toBe(true);
    }
    expect(limiter.check('alice', 'inspect_table').allowed).toBe(false);
  });

  it('never exceeds capacity on refill', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({ now: clock.now });
    clock.tick(3_600_000); // an hour idle: must cap at capacity, not grow unbounded
    expect(limiter.ruleFor('inspect_table').capacity).toBe(30);
    for (let i = 0; i < 30; i += 1) {
      expect(limiter.check('alice', 'inspect_table').allowed).toBe(true);
    }
    expect(limiter.check('alice', 'inspect_table').allowed).toBe(false);
  });

  it('keys buckets by principal and tool key independently', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({ now: clock.now });
    for (let i = 0; i < 30; i += 1) {
      limiter.check('alice', 'inspect_table');
    }
    expect(limiter.check('alice', 'inspect_table').allowed).toBe(false);
    expect(limiter.check('bob', 'inspect_table').allowed).toBe(true);
    expect(limiter.check('alice', 'policy://summary').allowed).toBe(true);
  });

  it('reports remaining tokens on allowed decisions', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({ now: clock.now });
    const first = limiter.check('alice', 'inspect_table');
    const second = limiter.check('alice', 'inspect_table');
    expect(first.remaining).toBe(29);
    expect(second.remaining).toBe(28);
  });

  it('computes retryAfterSeconds from the refill deficit (and at least 1)', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({
      now: clock.now,
      toolLimits: { slow_tool: { capacity: 1, refillPerSecond: 0.5 } },
    });
    expect(limiter.check('alice', 'slow_tool').allowed).toBe(true);
    const refused = limiter.check('alice', 'slow_tool');
    expect(refused.allowed).toBe(false);
    expect(refused.retryAfterSeconds).toBe(2); // 0.5 tokens/s -> 2s per token
  });

  it('evicts least-recently-used buckets beyond maxBuckets', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({ now: clock.now, maxBuckets: 2 });
    limiter.check('alice', 'a');
    limiter.check('bob', 'a');
    limiter.check('carol', 'a'); // alice evicted
    expect(limiter.size).toBe(2);
    // Re-creating alice's bucket consumes fresh capacity (it was evicted),
    // while carol is still tracked.
    expect(limiter.check('alice', 'a').allowed).toBe(true);
  });

  it('refreshes LRU position on access so active keys survive eviction', () => {
    const clock = makeClock();
    const limiter = new TokenBucketRateLimiter({ now: clock.now, maxBuckets: 2 });
    limiter.check('alice', 'a');
    limiter.check('bob', 'a');
    limiter.check('alice', 'a'); // alice refreshed; bob now oldest
    limiter.check('carol', 'a'); // bob evicted, alice survives
    expect(limiter.size).toBe(2);
    // Alice's remaining capacity reflects her two earlier consumptions.
    for (let i = 0; i < 28; i += 1) {
      limiter.check('alice', 'a');
    }
    expect(limiter.check('alice', 'a').allowed).toBe(false);
  });
});
