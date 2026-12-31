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
import type { AuthRuntime } from './auth/jwt.js';
import { createQueryguardServer, type QueryguardServerDeps } from './mcp/serverFactory.js';
import { logger } from './observability/logger.js';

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
 * Composes the HTTP surface: liveness/readiness endpoints plus the stateless
 * 2026-07-28 MCP endpoint (`legacy: 'reject'` - 2025-era traffic is refused
 * with the unsupported-protocol-version error). Host/Origin guards run in
 * front of the MCP route; `/healthz` and `/readyz` stay open for probes.
 * When `auth` is set, the RFC 9728 discovery document is served
 * unauthenticated and every other MCP request must carry a valid bearer
 * token (challenges are answered before the MCP handler sees the request).
 */
export function createHttpApp(options: HttpAppOptions = {}): HttpApp {
  const { readinessCheck, serverDeps, mcpServerFactory, auth } = options;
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
      await nodeHandler(toAdapterRequest(req, authInfo), res);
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
