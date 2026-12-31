import { describe, expect, it } from 'vitest';
import {
  currentTraceId,
  parseTraceId,
  runWithRequestContext,
} from '../../src/observability/requestContext.js';

/**
 * Phase 6c unit suite: the bounded, safe `x-request-id` handling and the
 * AsyncLocalStorage request context the audit trail reads from.
 */

describe('Phase 6c - parseTraceId', () => {
  it('accepts bounded safe ids', () => {
    expect(parseTraceId('abc.DEF-123_x')).toBe('abc.DEF-123_x');
    expect(parseTraceId('  padded-ok  ')).toBe('padded-ok');
    expect(parseTraceId('a'.repeat(128))).toBe('a'.repeat(128));
  });

  it('rejects empty, overlong, and unsafe values', () => {
    expect(parseTraceId('')).toBeUndefined();
    expect(parseTraceId('   ')).toBeUndefined();
    expect(parseTraceId('a'.repeat(129))).toBeUndefined();
    expect(parseTraceId('has space')).toBeUndefined();
    expect(parseTraceId('quote"injection')).toBeUndefined();
    expect(parseTraceId('sql;DROP TABLE')).toBeUndefined();
    expect(parseTraceId('emoji-🎉')).toBeUndefined();
    expect(parseTraceId(undefined)).toBeUndefined();
    expect(parseTraceId([])).toBeUndefined();
  });

  it('uses the first value when the header repeats', () => {
    expect(parseTraceId(['first-id', 'second-id'])).toBe('first-id');
    expect(parseTraceId(['bad id', 'second-id'])).toBeUndefined();
  });
});

describe('Phase 6c - request context', () => {
  it('exposes the trace id only inside the bound scope', () => {
    expect(currentTraceId()).toBeUndefined();
    const observed = runWithRequestContext({ traceId: 'ctx-1' }, () => currentTraceId());
    expect(observed).toBe('ctx-1');
    expect(currentTraceId()).toBeUndefined();
  });

  it('isolates nested scopes', () => {
    runWithRequestContext({ traceId: 'outer' }, () => {
      expect(currentTraceId()).toBe('outer');
      runWithRequestContext({ traceId: 'inner' }, () => {
        expect(currentTraceId()).toBe('inner');
      });
      expect(currentTraceId()).toBe('outer');
    });
  });
});
