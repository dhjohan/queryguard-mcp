import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import {
  localhostHostValidation,
  localhostOriginValidation,
  type NodeIncomingMessageLike,
  toNodeHandler,
} from '@modelcontextprotocol/node';
import { createMcpHandler, type McpServerFactory } from '@modelcontextprotocol/server';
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
}

/**
 * Bridges `node:http`'s `IncomingMessage` to the SDK's duck-typed request
 * shape. Under `exactOptionalPropertyTypes` the SDK's optional properties
 * (which forbid an explicit `undefined`) are stricter than node:http's own
 * types, so the shape is rebuilt field-by-field instead of cast. The adapter
 * only reads these fields and iterates the request body.
 */
function toAdapterRequest(req: IncomingMessage): NodeIncomingMessageLike {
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
  return bridged;
}

/**
 * Composes the HTTP surface: liveness/readiness endpoints plus the stateless
 * 2026-07-28 MCP endpoint (`legacy: 'reject'` — 2025-era traffic is refused
 * with the unsupported-protocol-version error). Host/Origin guards run in
 * front of the MCP route; `/healthz` and `/readyz` stay open for probes.
 */
export function createHttpApp(options: HttpAppOptions = {}): HttpApp {
  const { readinessCheck, serverDeps, mcpServerFactory } = options;
  const handler = createMcpHandler(mcpServerFactory ?? (() => createQueryguardServer(serverDeps)), {
    legacy: 'reject',
  });
  const nodeHandler = toNodeHandler(handler);
  const validateHost = localhostHostValidation();
  const validateOrigin = localhostOriginValidation();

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
    if (probePath === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }
    if (probePath === '/readyz') {
      void handleReadiness(res);
      return;
    }
    if (!validateHost(req, res)) {
      return;
    }
    if (!validateOrigin(req, res)) {
      return;
    }
    void nodeHandler(toAdapterRequest(req), res);
  });

  return {
    server,
    close: () => handler.close(),
  };
}
