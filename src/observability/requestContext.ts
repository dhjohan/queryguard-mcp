import { AsyncLocalStorage } from 'node:async_hooks';

/**
 * Per-request context carried through the async call stack (Phase 6c).
 *
 * The HTTP edge mints/validates the `x-request-id` (bounded, safe charset),
 * binds it here, and the audit trail reads it out - the SQL pipeline never
 * sees headers, and the value is logged verbatim (it is treated as an opaque
 * correlation id, never as SQL or credentials).
 */

export interface RequestContext {
  traceId?: string | undefined;
}

const als = new AsyncLocalStorage<RequestContext>();
const TRACE_ID_PATTERN = /^[A-Za-z0-9._-]{1,128}$/;

/** Returns the bounded, safe trace id from an `x-request-id` header value. */
export function parseTraceId(headerValue: string | string[] | undefined): string | undefined {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  return TRACE_ID_PATTERN.test(trimmed) ? trimmed : undefined;
}

/** Runs `fn` with the request context bound to the current async stack. */
export function runWithRequestContext<T>(context: RequestContext, fn: () => T): T {
  return als.run(context, fn);
}

/** The trace id of the current request, or `undefined` outside a request scope. */
export function currentTraceId(): string | undefined {
  return als.getStore()?.traceId;
}
