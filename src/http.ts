import { createServer, type IncomingMessage, type Server } from 'node:http';
import {
  localhostHostValidation,
  localhostOriginValidation,
  type NodeIncomingMessageLike,
  toNodeHandler,
} from '@modelcontextprotocol/node';
import { createMcpHandler } from '@modelcontextprotocol/server';
import { createQueryguardServer } from './mcp/serverFactory.js';

export interface HttpApp {
  server: Server;
  /** Tears down the MCP handler's per-request transport state. */
  close: () => Promise<void>;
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
 * Composes the HTTP surface: a liveness endpoint plus the stateless
 * 2026-07-28 MCP endpoint (`legacy: 'reject'` — 2025-era traffic is refused
 * with the unsupported-protocol-version error). Host/Origin guards run in
 * front of the MCP route; `/healthz` stays open for liveness probes.
 */
export function createHttpApp(): HttpApp {
  const handler = createMcpHandler(createQueryguardServer, { legacy: 'reject' });
  const nodeHandler = toNodeHandler(handler);
  const validateHost = localhostHostValidation();
  const validateOrigin = localhostOriginValidation();

  const server = createServer((req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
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
