import { createHash } from 'node:crypto';
import {
  type AuthInfo,
  getOAuthProtectedResourceMetadataUrl,
  OAuthError,
  OAuthErrorCode,
  type OAuthProtectedResourceMetadata,
} from '@modelcontextprotocol/server';
import { createRemoteJWKSet, type JWTVerifyGetKey, jwtVerify } from 'jose';
import { logger } from '../observability/logger.js';

/**
 * Bearer authentication for the resource server (`PLAN.md` Phase 6a).
 *
 * `loadAuthConfig` reads the `AUTH_*` environment and is all-or-nothing:
 * either every variable is set (validated, fail fast) or none are - and in
 * `NODE_ENV=production` "none are" is a startup error (fail closed), while in
 * development it is a logged, disabled gate. `createAuthRuntime` builds the
 * RFC 9728 Protected Resource Metadata document (cached at composition time)
 * and the `OAuthTokenVerifier`-compatible `verifyAccessToken` the SDK's
 * bearer-auth gate calls. Verification is local JWKS + `iss`/`aud`/`exp`/`sub`
 * enforcement - this module never introspects tokens over the network and
 * never sees the raw `Authorization` header (the gate in `src/http.ts` does).
 */

/** Thrown when the `AUTH_*` environment is missing or malformed. */
export class AuthConfigError extends Error {
  override readonly name = 'AuthConfigError';
}

export interface AuthConfig {
  /** RFC 7523 issuer (`iss`) - exact match, no fragment/query. */
  issuer: string;
  /** RFC 8707 resource identifier = this server's public URL (drives `aud`). */
  audience: string;
  /** HTTPS JWKS endpoint (localhost/127.0.0.1 may use HTTP for local dev). */
  jwksUrl: string;
  /** Asymmetric JOSE algorithms accepted for signature verification. */
  algorithms: string[];
  /** Clock skew tolerance in seconds (0-300, default 5). */
  clockToleranceSeconds: number;
  /** Local-testing escape hatch relaxing the HTTPS requirement for the issuer. */
  allowInsecureIssuer: boolean;
}

export interface AuthRuntime {
  config: AuthConfig;
  /** RFC 9728 document served at /.well-known/oauth-protected-resource* (public). */
  protectedResourceMetadata: OAuthProtectedResourceMetadata;
  /** Path-aware well-known URL for the document above (advertised in challenges). */
  protectedResourceMetadataUrl: string;
  /** `OAuthTokenVerifier`-compatible: throws OAuthError(InvalidToken) on any failure. */
  verifyAccessToken(token: string): Promise<AuthInfo>;
}

/** The four scopes this resource server understands (`scopeChallenge`s reference them). */
export const AUTH_SCOPES = [
  'schema:read',
  'query:explain',
  'query:execute',
  'query:approve_expensive',
] as const;

const DEFAULT_ALGORITHMS: readonly string[] = ['RS256', 'ES256', 'PS256'];
const SUPPORTED_ALGORITHMS = new Set([
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
]);
const MAX_SCOPES = 512;

type Env = Record<string, string | undefined>;

function isSet(value: string | undefined): value is string {
  return value !== undefined && value.trim() !== '';
}

function isLocalHostname(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
}

function parseScopedUrl(
  name: string,
  raw: string,
  allowInsecure: boolean,
  allowQuery = false,
): string {
  const trimmed = raw.trim();
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new AuthConfigError(`${name} must be an absolute URL (got ${JSON.stringify(raw)})`);
  }
  if (url.hash !== '') {
    throw new AuthConfigError(`${name} must not include a fragment`);
  }
  if (!allowQuery && url.search !== '') {
    throw new AuthConfigError(`${name} must not include a query string`);
  }
  if (url.protocol === 'https:') {
    return trimmed;
  }
  if (url.protocol === 'http:' && (isLocalHostname(url.hostname) || allowInsecure)) {
    return trimmed;
  }
  throw new AuthConfigError(
    `${name} must use HTTPS (HTTP is allowed only for localhost/127.0.0.1 or with AUTH_ALLOW_INSECURE_ISSUER=true)`,
  );
}

function parseAlgorithms(raw: string | undefined): string[] {
  if (!isSet(raw)) {
    return [...DEFAULT_ALGORITHMS];
  }
  const list = raw
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (list.length === 0) {
    throw new AuthConfigError('AUTH_ALGORITHMS must name at least one algorithm');
  }
  for (const alg of list) {
    if (alg === 'none' || /^HS/i.test(alg) || /^A\d/i.test(alg)) {
      throw new AuthConfigError(
        `AUTH_ALGORITHMS entry ${alg} is refused (symmetric/'none' algorithms are never accepted)`,
      );
    }
    if (!SUPPORTED_ALGORITHMS.has(alg)) {
      throw new AuthConfigError(
        `AUTH_ALGORITHMS entry ${alg} is not a supported asymmetric JOSE algorithm`,
      );
    }
  }
  return [...new Set(list)];
}

function parseClockTolerance(raw: string | undefined): number {
  if (!isSet(raw)) {
    return 5;
  }
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 300) {
    throw new AuthConfigError('AUTH_CLOCK_TOLERANCE_SECONDS must be an integer between 0 and 300');
  }
  return parsed;
}

function parseBooleanFlag(raw: string | undefined): boolean {
  if (!isSet(raw)) {
    return false;
  }
  const normalized = raw.trim().toLowerCase();
  return normalized === 'true' || normalized === '1';
}

/**
 * Reads the `AUTH_*` environment. Returns `undefined` when bearer auth is
 * fully disabled (dev/test convenience); throws `AuthConfigError` when the
 * configuration is partial or malformed, or when production has no auth at
 * all (fail closed).
 */
export function loadAuthConfig(env: Env = process.env): AuthConfig | undefined {
  const issuer = env.AUTH_ISSUER;
  const audience = env.AUTH_AUDIENCE;
  const jwksUrl = env.AUTH_JWKS_URL;
  const allowInsecureIssuer = parseBooleanFlag(env.AUTH_ALLOW_INSECURE_ISSUER);

  if (!isSet(issuer) && !isSet(audience) && !isSet(jwksUrl)) {
    if (env.NODE_ENV === 'production') {
      throw new AuthConfigError(
        'AUTH_ISSUER, AUTH_AUDIENCE and AUTH_JWKS_URL are required when NODE_ENV=production; refusing to start without them',
      );
    }
    logger.warn(
      'AUTH_ISSUER, AUTH_AUDIENCE and AUTH_JWKS_URL are not set; bearer authentication is disabled (development mode)',
    );
    return undefined;
  }
  if (!isSet(issuer) || !isSet(audience) || !isSet(jwksUrl)) {
    const missing: string[] = [];
    if (!isSet(issuer)) {
      missing.push('AUTH_ISSUER');
    }
    if (!isSet(audience)) {
      missing.push('AUTH_AUDIENCE');
    }
    if (!isSet(jwksUrl)) {
      missing.push('AUTH_JWKS_URL');
    }
    throw new AuthConfigError(
      `AUTH_ISSUER, AUTH_AUDIENCE and AUTH_JWKS_URL must be set together; missing: ${missing.join(', ')}`,
    );
  }
  return {
    issuer: parseScopedUrl('AUTH_ISSUER', issuer, allowInsecureIssuer),
    audience: parseScopedUrl('AUTH_AUDIENCE', audience, allowInsecureIssuer),
    jwksUrl: parseScopedUrl('AUTH_JWKS_URL', jwksUrl, allowInsecureIssuer, true),
    algorithms: parseAlgorithms(env.AUTH_ALGORITHMS),
    clockToleranceSeconds: parseClockTolerance(env.AUTH_CLOCK_TOLERANCE_SECONDS),
    allowInsecureIssuer,
  };
}

function firstString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() !== '' ? value : undefined;
}

function tokenFingerprint(token: string): string {
  return createHash('sha256').update(token).digest('hex').slice(0, 16);
}

/** Parses the RFC 6749 `scope` string and the Azure-style `scp` (string | string[]). */
function parseScopes(scope: unknown, scp: unknown): string[] {
  const out = new Set<string>();
  const addFromString = (value: unknown): void => {
    if (typeof value !== 'string') {
      return;
    }
    for (const part of value.split(/\s+/)) {
      if (out.size >= MAX_SCOPES) {
        return;
      }
      if (part.length > 0) {
        out.add(part);
      }
    }
  };
  addFromString(scope);
  if (Array.isArray(scp)) {
    for (const entry of scp) {
      if (out.size >= MAX_SCOPES) {
        break;
      }
      if (typeof entry === 'string' && entry.length > 0) {
        out.add(entry);
      }
    }
  } else {
    addFromString(scp);
  }
  return [...out];
}

export interface AuthRuntimeOptions {
  /** Test seam: overrides the remote JWKS (e.g. a local key set - no network). */
  keySet?: JWTVerifyGetKey;
}

export function createAuthRuntime(
  config: AuthConfig,
  options: AuthRuntimeOptions = {},
): AuthRuntime {
  const keySet = options.keySet ?? createRemoteJWKSet(new URL(config.jwksUrl));
  const audienceUrl = new URL(config.audience);
  const protectedResourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(audienceUrl);

  // The RFC 9728 document is static by construction and validated at startup
  // (the config enforces HTTPS/no-fragment on the issuer); no AS metadata is
  // served - inventing a pass-through document would fabricate AS endpoints
  // this deployment does not own.
  const protectedResourceMetadata: OAuthProtectedResourceMetadata = {
    resource: audienceUrl.href,
    authorization_servers: [config.issuer],
    scopes_supported: [...AUTH_SCOPES],
    resource_name: 'queryguard-mcp',
  };

  const verifyAccessToken = async (token: string): Promise<AuthInfo> => {
    let payload: Awaited<ReturnType<typeof jwtVerify>>['payload'];
    try {
      const verified = await jwtVerify(token, keySet, {
        issuer: config.issuer,
        audience: config.audience,
        algorithms: config.algorithms,
        clockTolerance: config.clockToleranceSeconds,
        requiredClaims: ['sub', 'exp'],
      });
      payload = verified.payload;
    } catch {
      // Never log the token or its header - a fingerprint is enough to
      // correlate with the client's own request logs.
      logger.warn(
        { tokenFingerprint: tokenFingerprint(token) },
        'bearer token verification failed',
      );
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'Invalid token');
    }
    const sub = payload.sub;
    const exp = payload.exp;
    if (sub === undefined || sub.trim() === '' || typeof exp !== 'number') {
      logger.warn(
        { tokenFingerprint: tokenFingerprint(token) },
        'bearer token missing required claims',
      );
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'Invalid token');
    }
    const clientId = firstString(payload.client_id) ?? firstString(payload.azp) ?? sub;
    return {
      token: 'redacted',
      clientId,
      scopes: parseScopes(payload.scope, payload.scp),
      expiresAt: exp,
      resource: audienceUrl,
      extra: { sub },
    };
  };

  return {
    config,
    protectedResourceMetadata,
    protectedResourceMetadataUrl,
    verifyAccessToken,
  };
}
