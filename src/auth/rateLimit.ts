/**
 * Per-principal token-bucket rate limiter (`PLAN.md` Phase 6b).
 *
 * In-memory, process-local - the honest trade-off for a stateless replica
 * fleet: limits bound per-replica, not globally. The bucket key is
 * `${principal}|${toolKey}` where the principal is the verified `sub` (or
 * `'anon'` when auth is disabled, matching the MRTR bind) and the tool key
 * comes from `normalizeRateLimitToolKey` (a small allowlist; anything else
 * buckets as `'other'`).
 *
 * Buckets live in a bounded LRU `Map` (`maxBuckets`, default 10 000): stale
 * keys are evicted first so a spray of synthetic principals cannot grow
 * memory without bound. Refills are computed lazily from elapsed wall time;
 * `now` is injectable for deterministic tests.
 *
 * This module holds no query semantics - it never reads SQL, headers, or
 * tokens, only the already-classified tool key and the principal.
 */

export interface RateLimitRule {
  /** Maximum tokens (burst capacity). */
  capacity: number;
  /** Tokens refilled per second. */
  refillPerSecond: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  /** Whole seconds until at least one token is available (only when refused). */
  retryAfterSeconds?: number;
  /** Tokens left after this decision (only when allowed). */
  remaining?: number;
}

export interface TokenBucketRateLimiterOptions {
  /** Per-tool overrides; callers may pass partial rules (defaults otherwise). */
  toolLimits?: Readonly<Record<string, RateLimitRule>>;
  /** Default rule for unlisted tool keys (e.g. `'other'`). */
  defaultLimit?: RateLimitRule;
  /** Maximum distinct buckets retained; LRU eviction beyond this. */
  maxBuckets?: number;
  /** Clock, milliseconds. Defaults to `Date.now`. */
  now?: () => number;
}

const DEFAULT_LIMIT: RateLimitRule = { capacity: 30, refillPerSecond: 5 };
const DEFAULT_TOOL_LIMITS: Readonly<Record<string, RateLimitRule>> = {
  execute_query: { capacity: 10, refillPerSecond: 1 },
  explain_query: { capacity: 20, refillPerSecond: 2 },
};
const DEFAULT_MAX_BUCKETS = 10_000;

/** Bounds for `retryAfterSeconds`: never zero, never absurdly large. */
const MAX_RETRY_AFTER_SECONDS = 3600;

/**
 * Maps a JSON-RPC method + params to one of the allowlisted tool keys.
 * Unknown methods/tools collapse to `'other'`.
 */
export function normalizeRateLimitToolKey(method: string, params: unknown): string {
  if (method === 'tools/call') {
    const name = readString(params, 'name');
    if (name === 'inspect_table' || name === 'explain_query' || name === 'execute_query') {
      return name;
    }
    return 'other';
  }
  if (method === 'resources/read') {
    const uri = readString(params, 'uri');
    if (uri === 'schema://catalog') {
      return 'schema://catalog';
    }
    if (uri === 'policy://summary') {
      return 'policy://summary';
    }
    if (uri?.startsWith('schema://tables/')) {
      return 'schema://tables/*';
    }
    return 'other';
  }
  return 'other';
}

function readString(params: unknown, key: string): string | undefined {
  if (typeof params !== 'object' || params === null) {
    return undefined;
  }
  const record = params as Record<string, unknown>;
  const value = record[key];
  return typeof value === 'string' && value !== '' ? value : undefined;
}

interface Bucket {
  tokens: number;
  updatedAtMs: number;
}

export class TokenBucketRateLimiter {
  private readonly buckets = new Map<string, Bucket>();
  private readonly toolLimits: Readonly<Record<string, RateLimitRule>>;
  private readonly defaultLimit: RateLimitRule;
  private readonly maxBuckets: number;
  private readonly now: () => number;

  constructor(options: TokenBucketRateLimiterOptions = {}) {
    this.toolLimits = { ...DEFAULT_TOOL_LIMITS, ...options.toolLimits };
    this.defaultLimit = options.defaultLimit ?? DEFAULT_LIMIT;
    this.maxBuckets = Math.max(1, options.maxBuckets ?? DEFAULT_MAX_BUCKETS);
    this.now = options.now ?? (() => Date.now());
  }

  /** Rule for one tool key (override if present, else the default). */
  ruleFor(toolKey: string): RateLimitRule {
    return this.toolLimits[toolKey] ?? this.defaultLimit;
  }

  /** Number of buckets currently retained (testing/observability seam). */
  get size(): number {
    return this.buckets.size;
  }

  /** Consumes one token for `principal`/`toolKey`; decides allow/refuse. */
  check(principal: string, toolKey: string): RateLimitDecision {
    const rule = this.ruleFor(toolKey);
    const key = `${principal}|${toolKey}`;
    const now = this.now();
    let bucket = this.buckets.get(key);
    if (bucket === undefined) {
      bucket = { tokens: rule.capacity, updatedAtMs: now };
      this.buckets.set(key, bucket);
      this.evictOverflow();
    } else {
      const elapsedSeconds = Math.max(0, (now - bucket.updatedAtMs) / 1000);
      bucket.tokens = Math.min(
        rule.capacity,
        bucket.tokens + elapsedSeconds * rule.refillPerSecond,
      );
      bucket.updatedAtMs = now;
      // Refresh LRU position on every access.
      this.buckets.delete(key);
      this.buckets.set(key, bucket);
    }

    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true, remaining: Math.floor(bucket.tokens) };
    }
    const deficit = 1 - bucket.tokens;
    const retryAfterSeconds = Math.min(
      MAX_RETRY_AFTER_SECONDS,
      Math.max(1, Math.ceil(deficit / rule.refillPerSecond)),
    );
    return { allowed: false, retryAfterSeconds };
  }

  /** Evicts least-recently-used buckets beyond `maxBuckets`. */
  private evictOverflow(): void {
    while (this.buckets.size > this.maxBuckets) {
      const oldest = this.buckets.keys().next();
      if (oldest.done) {
        return;
      }
      this.buckets.delete(oldest.value);
    }
  }
}
