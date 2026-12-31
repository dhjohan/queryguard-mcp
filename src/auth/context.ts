import type { AuthInfo, ServerContext } from '@modelcontextprotocol/server';

/**
 * Readers for the authenticated principal on a `ServerContext`.
 *
 * The SDK's HTTP edge passes the verified `AuthInfo` verbatim to the MCP
 * request context as `ctx.http.authInfo`, but the published type of
 * `ctx.http` does not declare it - hence the narrow cast here instead of
 * `any` or `@ts-ignore`. `undefined` in means auth is disabled and every
 * principal is treated as `'anon'`.
 */

/** Runtime shape of `ctx.http`: `authInfo` present when a gate verified one. */
type HttpWithAuth = ServerContext['http'] & { authInfo?: AuthInfo };

/** The verified `AuthInfo` for this request, or `undefined` when auth is disabled. */
export function readAuthInfo(ctx: ServerContext): AuthInfo | undefined {
  const http = ctx.http as HttpWithAuth | undefined;
  return http?.authInfo;
}

/** The `sub` on a verified `AuthInfo`, or `undefined` when absent. */
export function readAuthSubjectFromInfo(info: AuthInfo | undefined): string | undefined {
  const sub = info?.extra?.sub;
  return typeof sub === 'string' && sub.length > 0 ? sub : undefined;
}

/** The authenticated subject (`sub`) for this request, or `undefined` when absent. */
export function readAuthSubject(ctx: ServerContext): string | undefined {
  return readAuthSubjectFromInfo(readAuthInfo(ctx));
}

/** The scopes on the verified token, or `undefined` when auth is disabled. */
export function readAuthScopes(ctx: ServerContext): readonly string[] | undefined {
  return readAuthInfo(ctx)?.scopes;
}
