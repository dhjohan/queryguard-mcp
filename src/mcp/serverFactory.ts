import { McpServer } from '@modelcontextprotocol/server';

/**
 * Builds a fresh server instance for one serving unit (a single HTTP request
 * under the stateless 2026-07-28 pattern). No shared session state is kept
 * between instances; tools and resources are registered in later phases.
 */
export function createQueryguardServer(): McpServer {
  const server = new McpServer({ name: 'queryguard-mcp', version: '0.1.0' });
  return server;
}
