/**
 * Shared test helper for the 2026-07-28 modern-envelope MCP HTTP protocol.
 *
 * The SDK's inbound ladder requires `MCP-Protocol-Version` and `Mcp-Method`
 * headers on every modern request, and requires `Mcp-Name` for the methods
 * in its name-source table (`tools/call` -> `params.name`,
 * `resources/read` -> `params.uri`). A missing or mismatched header is a
 * `-32020` HeaderMismatch (HTTP 400) before any handler runs. This helper
 * sets all required headers with matching values; tests that deliberately
 * spoof pass overrides via `options.toolName` / `options.resourceUri` /
 * `options.headers`.
 *
 * The `_meta` envelope carries the two required keys
 * (`io.modelcontextprotocol/protocolVersion`,
 * `io.modelcontextprotocol/clientCapabilities`) plus an optional clientInfo;
 * the schema is loose, so foreign keys pass through.
 */

export const MODERN_VERSION = '2026-07-28';

export interface McpRpcResponse {
  jsonrpc: '2.0';
  id: number | string | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

export interface RpcOptions {
  headers?: Record<string, string>;
  clientCapabilities?: Record<string, unknown>;
  protocolVersion?: string;
  /** Overrides the `Mcp-Name` header for `tools/call` (spoofing tests). */
  toolName?: string;
  /** Overrides the `Mcp-Name` header for `resources/read` (spoofing tests). */
  resourceUri?: string;
}

export async function rpc(
  baseUrl: string,
  method: string,
  params: Record<string, unknown> = {},
  options: RpcOptions = {},
): Promise<{ status: number; body: McpRpcResponse; headers: Headers }> {
  const version = options.protocolVersion ?? MODERN_VERSION;
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'MCP-Protocol-Version': version,
    'Mcp-Method': method,
    ...options.headers,
  };
  // Mirror the SDK's MCP_NAME_HEADER_SOURCE table: tools/call -> name,
  // resources/read -> uri. Missing or mismatched -> -32020 (HTTP 400).
  if (method === 'tools/call') {
    const name = options.toolName ?? (typeof params.name === 'string' ? params.name : undefined);
    if (name !== undefined && headers['Mcp-Name'] === undefined) {
      headers['Mcp-Name'] = name;
    }
  }
  if (method === 'resources/read') {
    const uri = options.resourceUri ?? (typeof params.uri === 'string' ? params.uri : undefined);
    if (uri !== undefined && headers['Mcp-Name'] === undefined) {
      headers['Mcp-Name'] = uri;
    }
  }
  const response = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': version,
          'io.modelcontextprotocol/clientCapabilities': options.clientCapabilities ?? {},
          'io.modelcontextprotocol/clientInfo': { name: 'mcp-http-test', version: '0.1.0' },
        },
      },
    }),
  });
  const body = (await response.json()) as McpRpcResponse;
  return { status: response.status, body, headers: response.headers };
}
