import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import {
  localhostHostValidation,
  localhostOriginValidation,
  type NodeIncomingMessageLike,
  toNodeHandler,
} from '@modelcontextprotocol/node';
import {
  type AuthInfo,
  createMcpHandler,
  type McpServerFactory,
  requireBearerAuth,
} from '@modelcontextprotocol/server';
import { readAuthSubjectFromInfo } from './auth/context.js';
import type { AuthRuntime } from './auth/jwt.js';
import { normalizeRateLimitToolKey, TokenBucketRateLimiter } from './auth/rateLimit.js';
import { createQueryguardServer, type QueryguardServerDeps } from './mcp/serverFactory.js';
import { logger } from './observability/logger.js';
import type { Metrics } from './observability/metrics.js';
import { parseTraceId, runWithRequestContext } from './observability/requestContext.js';

export interface HttpApp {
  server: Server;
  /** Tears down the MCP handler's per-request transport state. */
  close: () => Promise<void>;
}

export interface HttpAppOptions {
  /** Resolves true when Postgres is reachable; omitted means "not ready". */
  readinessCheck?: () => Promise<boolean>;
  /** Dependencies for DB-backed MCP tools and resources. */
  serverDeps?: QueryguardServerDeps;
  /**
   * Overrides the default per-request factory. Exists so tests can inject a
   * custom server surface (e.g. a dummy tool) without a database. When set,
   * `serverDeps` is ignored by this option's consumer.
   */
  mcpServerFactory?: McpServerFactory;
  /**
   * Bearer auth runtime (Phase 6a). When set, every request that is not a
   * probe or the RFC 9728 discovery document must carry a valid bearer
   * token; the verified `AuthInfo` is bridged into the MCP request context
   * as `ctx.http.authInfo`. When unset, the gate is disabled entirely
   * (development/test posture).
   */
  auth?: AuthRuntime;
  /**
   * Rate limiter (Phase 6b). `undefined` installs the default token-bucket
   * limiter (production posture); `false` disables limiting; a constructed
   * `TokenBucketRateLimiter` overrides the defaults. Probes and the RFC 9728
   * document are never limited; the limiter runs after auth, before the
   * MCP handler.
   */
  rateLimiter?: TokenBucketRateLimiter | false;
  /**
   * Metrics registry served by `GET /metrics` (Phase 6c). Undefined disables
   * the route (404), as does an unset `metricsToken` - metrics must never be
   * served unauthenticated.
   */
  metrics?: Metrics;
  /**
   * Bearer token required to scrape `/metrics`. Unset/empty -> the route
   * answers 404. Compared via SHA-256 + `timingSafeEqual`.
   */
  metricsToken?: string;
}

/**
 * Bridges `node:http`'s `IncomingMessage` to the SDK's duck-typed request
 * shape. Under `exactOptionalPropertyTypes` the SDK's optional properties
 * (which forbid an explicit `undefined`) are stricter than node:http's own
 * types, so the shape is rebuilt field-by-field instead of cast. The adapter
 * only reads these fields and iterates the request body. When a gate
 * verified one, the `AuthInfo` rides on `auth` - `toNodeHandler` forwards it
 * as the handler's pass-through `authInfo`.
 */
function toAdapterRequest(req: IncomingMessage, authInfo?: AuthInfo): NodeIncomingMessageLike {
  const bridged: NodeIncomingMessageLike = {
    [Symbol.asyncIterator]: () => req[Symbol.asyncIterator](),
    headers: req.headers,
  };
  if (req.method !== undefined) {
    bridged.method = req.method;
  }
  if (req.url !== undefined) {
    bridged.url = req.url;
  }
  if (authInfo !== undefined) {
    bridged.auth = authInfo;
  }
  return bridged;
}

/**
 * Builds the web-standard `Request` the bearer gate needs. The gate reads
 * only the `Authorization` header, so the body stream is deliberately not
 * consumed here - it stays attached for `toNodeHandler`.
 */
function toGateRequest(req: IncomingMessage): Request {
  const host = req.headers.host ?? 'localhost';
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined) {
      continue;
    }
    headers.set(name, Array.isArray(value) ? value.join(', ') : value);
  }
  const url = new URL(req.url ?? '/', `http://${host}`);
  return new Request(url, { method: req.method ?? 'GET', headers });
}

/** Writes a web-standard `Response` (an auth challenge or metadata doc) to the node response. */
async function writeWebResponse(response: Response, res: ServerResponse): Promise<void> {
  const body = Buffer.from(await response.arrayBuffer());
  const headers: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headers[key] = value;
  });
  res.writeHead(response.status, headers);
  res.end(body);
}

/** RFC 9728 path-aware well-known path check. */
function isProtectedResourcePath(probePath: string): boolean {
  return (
    probePath === '/.well-known/oauth-protected-resource' ||
    probePath.startsWith('/.well-known/oauth-protected-resource/')
  );
}

/** Serves the cached RFC 9728 Protected Resource Metadata document (unauthenticated, public). */
function serveProtectedResourceMetadata(
  req: IncomingMessage,
  res: ServerResponse,
  auth: AuthRuntime,
): void {
  const method = req.method ?? 'GET';
  if (method === 'OPTIONS') {
    const requested = req.headers['access-control-request-headers'];
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET, HEAD, OPTIONS',
      ...(typeof requested === 'string' && requested.length > 0
        ? { 'access-control-allow-headers': requested, vary: 'Access-Control-Request-Headers' }
        : {}),
    });
    res.end();
    return;
  }
  if (method !== 'GET' && method !== 'HEAD') {
    res.writeHead(405, {
      allow: 'GET, HEAD, OPTIONS',
      'access-control-allow-origin': '*',
      'content-type': 'application/json',
    });
    res.end(JSON.stringify({ error: 'method_not_allowed' }));
    return;
  }
  const body = Buffer.from(JSON.stringify(auth.protectedResourceMetadata), 'utf8');
  res.writeHead(200, {
    'content-type': 'application/json',
    'content-length': String(body.length),
    'access-control-allow-origin': '*',
    'cache-control': 'public, max-age=60',
  });
  if (method === 'HEAD') {
    res.end();
    return;
  }
  res.end(body);
}

/**
 * Extracts a Bearer credential from an Authorization header value (scheme is
 * case-insensitive). Hand-rolled instead of `/^Bearer\s+(.+)$/i`, which is
 * polynomial on pathological inputs (CodeQL js/polynomial-redos); this scan
 * is strictly linear. RFC 6750 defines SP after the scheme; runs of
 * space/tab are tolerated, exactly one token is returned.
 */
function extractBearerToken(header: string | string[] | undefined): string | undefined {
  const raw = Array.isArray(header) ? header[0] : header;
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!trimmed.toLowerCase().startsWith('bearer')) {
    return undefined;
  }
  const rest = trimmed.slice('bearer'.length);
  const token = rest.trimStart();
  if (token.length === 0 || token === rest) {
    // No whitespace between scheme and credentials (or nothing left).
    return undefined;
  }
  return token;
}

/** Compares two bearer tokens via SHA-256 digests (constant time, no length leak). */
function metricsTokenMatches(presented: string, expected: string): boolean {
  const a = createHash('sha256').update(presented).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

/**
 * Serves the Prometheus text exposition (Phase 6c). Undefined registry or
 * token answers 404 (indistinguishable from "no such route"); otherwise a
 * valid `Authorization: Bearer <metricsToken>` is required. Deliberately not
 * host/origin gated, rate limited, or audited - scrapers poll in the open.
 */
function serveMetrics(
  req: IncomingMessage,
  res: ServerResponse,
  metrics: Metrics | undefined,
  metricsToken: string | undefined,
): void {
  if (metrics === undefined || metricsToken === undefined || metricsToken === '') {
    respondJson(res, 404, { error: 'not_found' });
    return;
  }
  const method = req.method ?? 'GET';
  if (method !== 'GET' && method !== 'HEAD') {
    res.writeHead(405, { allow: 'GET, HEAD', 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'method_not_allowed' }));
    return;
  }
  const presented = extractBearerToken(req.headers.authorization);
  if (presented === undefined || !metricsTokenMatches(presented, metricsToken)) {
    res.writeHead(401, {
      'content-type': 'application/json',
      'www-authenticate': 'Bearer realm="metrics", error="invalid_token"',
    });
    res.end(JSON.stringify({ error: 'invalid_token' }));
    return;
  }
  const body = Buffer.from(metrics.render(), 'utf8');
  res.writeHead(200, {
    'content-type': 'text/plain; version=0.0.4; charset=utf-8',
    'content-length': String(body.length),
    'cache-control': 'no-store',
  });
  if (method === 'HEAD') {
    res.end();
    return;
  }
  res.end(body);
}

/** Thrown when a POST body exceeds MAX_BODY_BYTES. */
class PayloadTooLargeError extends Error {
  override readonly name = 'PayloadTooLargeError';
}

const MAX_BODY_BYTES = 4 * 1024 * 1024;

/** Buffers a POST body with a hard cap (the SDK adapter's default is the same 4 MiB). */
async function readBodyBuffer(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
    size += buffer.length;
    if (size > maxBytes) {
      throw new PayloadTooLargeError(`request body exceeded ${maxBytes} bytes`);
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks);
}

/** Writes a small JSON response with the RFC 9728-style permissive CORS header. */
function respondJson(
  res: ServerResponse,
  status: number,
  body: Record<string, unknown>,
  extraHeaders: Record<string, string> = {},
): void {
  res.writeHead(status, {
    'content-type': 'application/json',
    'access-control-allow-origin': '*',
    ...extraHeaders,
  });
  res.end(JSON.stringify(body));
}

/** Wraps an already-buffered body in the adapter's request shape (parse-error replay). */
function replayAdapterRequest(
  req: IncomingMessage,
  authInfo: AuthInfo | undefined,
  raw: Buffer,
): NodeIncomingMessageLike {
  const base = toAdapterRequest(req, authInfo);
  return {
    ...base,
    [Symbol.asyncIterator]: async function* () {
      yield raw;
    },
  };
}

/**
 * Composes the HTTP surface: liveness/readiness endpoints plus the stateless
 * 2026-07-28 MCP endpoint (`legacy: 'reject'` - 2025-era traffic is refused
 * with the unsupported-protocol-version error). Host/Origin guards run in
 * front of the MCP route; `/healthz` and `/readyz` stay open for probes.
 * `/metrics` (Phase 6c) is served only when a `METRICS_TOKEN` is configured,
 * requires `Authorization: Bearer <token>`, and renders the Prometheus text
 * exposition. When `auth` is set, the RFC 9728 discovery document is served
 * unauthenticated and every other MCP request must carry a valid bearer
 * token (challenges are answered before the MCP handler sees the request).
 * The Phase 6b token-bucket limiter runs after auth, before the MCP handler
 * (429 + `Retry-After` when a principal's bucket is exhausted); probes, the
 * discovery document and `/metrics` are never limited. When the limiter is
 * enabled the POST body is buffered (4 MiB cap) so the tool key can be
 * classified; the parsed body is then handed to the MCP handler pre-parsed.
 * An `x-request-id` (bounded, safe charset) is bound to the async request
 * context for the audit trail.
 */
export function createHttpApp(options: HttpAppOptions = {}): HttpApp {
  const { readinessCheck, serverDeps, mcpServerFactory, auth, rateLimiter, metrics, metricsToken } =
    options;
  const limiter =
    rateLimiter === undefined
      ? new TokenBucketRateLimiter()
      : rateLimiter === false
        ? undefined
        : rateLimiter;
  const handler = createMcpHandler(mcpServerFactory ?? (() => createQueryguardServer(serverDeps)), {
    legacy: 'reject',
  });
  const nodeHandler = toNodeHandler(handler);
  const validateHost = localhostHostValidation();
  const validateOrigin = localhostOriginValidation();
  const authGate =
    auth === undefined
      ? undefined
      : requireBearerAuth({
          verifier: auth,
          expectedResource: new URL(auth.config.audience),
          resourceMetadataUrl: auth.protectedResourceMetadataUrl,
        });

  const handleReadiness = async (res: ServerResponse): Promise<void> => {
    let ready = false;
    if (readinessCheck) {
      try {
        ready = await readinessCheck();
      } catch (error) {
        logger.error({ err: error }, 'readiness check threw');
      }
    }
    res.writeHead(ready ? 200 : 503, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ status: ready ? 'ready' : 'not_ready' }));
  };

  const server = createServer((req, res) => {
    // Compare only the probe pathname (ignoring any query string / fragment
    // and a single trailing slash) so `/healthz?probe=1` still hits the
    // liveness/readiness probe instead of falling through to the MCP handler.
    const rawPath = req.url ?? '';
    const cut = rawPath.search(/[?#]/);
    let probePath = cut === -1 ? rawPath : rawPath.slice(0, cut);
    if (probePath.length > 1 && probePath.endsWith('/')) {
      probePath = probePath.slice(0, -1);
    }

    const traceId = parseTraceId(req.headers['x-request-id']);

    const handle = async (): Promise<void> => {
      if (probePath === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok' }));
        return;
      }
      if (probePath === '/readyz') {
        await handleReadiness(res);
        return;
      }
      if (probePath === '/metrics') {
        serveMetrics(req, res, metrics, metricsToken);
        return;
      }
      if (auth !== undefined && isProtectedResourcePath(probePath)) {
        serveProtectedResourceMetadata(req, res, auth);
        return;
      }
      if (!validateHost(req, res)) {
        return;
      }
      if (!validateOrigin(req, res)) {
        return;
      }
      let authInfo: AuthInfo | undefined;
      if (authGate !== undefined) {
        const outcome = await authGate(toGateRequest(req));
        if (outcome instanceof Response) {
          await writeWebResponse(outcome, res);
          return;
        }
        authInfo = outcome;
      }
      const contentType =
        typeof req.headers['content-type'] === 'string' ? req.headers['content-type'] : '';
      const isJsonPost =
        req.method === 'POST' && contentType.toLowerCase().includes('application/json');
      if (limiter !== undefined && isJsonPost) {
        let raw: Buffer;
        try {
          raw = await readBodyBuffer(req, MAX_BODY_BYTES);
        } catch (error) {
          if (error instanceof PayloadTooLargeError) {
            respondJson(res, 413, {
              error: 'payload_too_large',
              message: `Request body exceeded ${MAX_BODY_BYTES} bytes.`,
            });
            return;
          }
          throw error;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(raw.toString('utf8'));
        } catch {
          parsed = undefined;
        }
        const message =
          typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
            ? (parsed as Record<string, unknown>)
            : undefined;
        if (message !== undefined && typeof message.method === 'string') {
          const toolKey = normalizeRateLimitToolKey(message.method, message.params);
          const principal = readAuthSubjectFromInfo(authInfo) ?? 'anon';
          const decision = limiter.check(principal, toolKey);
          if (!decision.allowed) {
            const retryAfter = decision.retryAfterSeconds ?? 1;
            respondJson(
              res,
              429,
              {
                error: 'rate_limited',
                message: `Too many requests for ${toolKey}. Retry after ${retryAfter} seconds.`,
                retry_after: retryAfter,
              },
              { 'retry-after': String(retryAfter) },
            );
            return;
          }
        }
        if (parsed !== undefined) {
          // Hand the already-parsed message straight to the MCP handler.
          await runWithRequestContext({ traceId }, () =>
            nodeHandler(toAdapterRequest(req, authInfo), res, parsed),
          );
          return;
        }
        // Unparseable body: replay the buffered bytes so the MCP handler's
        // own parse-error path sees the exact same input as before.
        await runWithRequestContext({ traceId }, () =>
          nodeHandler(replayAdapterRequest(req, authInfo, raw), res),
        );
        return;
      }
      await runWithRequestContext({ traceId }, () =>
        nodeHandler(toAdapterRequest(req, authInfo), res),
      );
    };

    void handle().catch((error: unknown) => {
      logger.error({ err: error }, 'MCP request failed');
      if (res.headersSent) {
        res.end();
        return;
      }
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'internal_error' }));
    });
  });

  return {
    server,
    close: () => handler.close(),
  };
}
