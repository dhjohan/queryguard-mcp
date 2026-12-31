import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AUTH_SCOPES,
  AuthConfigError,
  type AuthRuntime,
  createAuthRuntime,
  loadAuthConfig,
} from '../../src/auth/jwt.js';
import { logger } from '../../src/observability/logger.js';

/**
 * Phase 6a unit suite: `loadAuthConfig` environment semantics (all-or-nothing,
 * fail closed in production, fail fast on malformed values) and
 * `createAuthRuntime.verifyAccessToken` (local JWKS verification, `iss`/`aud`/
 * `exp`/`sub` enforcement, `AuthInfo` shaping - the token itself is never
 * carried or logged).
 */

const ISSUER = 'https://issuer.example.com';
const AUDIENCE = 'https://mcp.example.com';
const JWKS = 'https://issuer.example.com/.well-known/jwks.json';
const VALID = { AUTH_ISSUER: ISSUER, AUTH_AUDIENCE: AUDIENCE, AUTH_JWKS_URL: JWKS };
const KID = 'unit-test-key';

function env(
  overrides: Record<string, string | undefined> = {},
): Record<string, string | undefined> {
  return { NODE_ENV: 'test', ...overrides };
}

function expectInvalidTokenError(error: unknown): void {
  expect(error).toBeInstanceOf(OAuthError);
  expect((error as OAuthError).code).toBe(OAuthErrorCode.InvalidToken);
}

/** Awaits the promise and asserts it rejects with an InvalidToken OAuthError. */
async function expectInvalidToken(promise: Promise<unknown>): Promise<void> {
  try {
    await promise;
  } catch (error) {
    expectInvalidTokenError(error);
    return;
  }
  expect.unreachable('expected verifyAccessToken to reject');
}

async function makeRuntime(): Promise<{
  runtime: AuthRuntime;
  privateKey: Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];
}> {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const publicJwk = await exportJWK(publicKey);
  const keySet = createLocalJWKSet({
    keys: [{ ...publicJwk, kid: KID, alg: 'RS256', use: 'sig' }],
  });
  const runtime = createAuthRuntime(
    {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksUrl: JWKS,
      algorithms: ['RS256'],
      clockToleranceSeconds: 5,
      allowInsecureIssuer: false,
    },
    { keySet },
  );
  return { runtime, privateKey };
}

type PrivateKey = Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];

function buildToken(
  privateKey: PrivateKey,
  claims: Record<string, unknown> = {},
  header: Record<string, unknown> = {},
  options: { issuer?: string; audience?: string; expiresAt?: number | string | Date } = {},
): Promise<string> {
  const builder = new SignJWT({ sub: 'alice', scope: 'schema:read query:execute', ...claims })
    .setProtectedHeader({ alg: 'RS256', kid: KID, ...header })
    .setIssuer(options.issuer ?? ISSUER)
    .setAudience(options.audience ?? AUDIENCE)
    .setIssuedAt();
  if (options.expiresAt !== undefined) {
    builder.setExpirationTime(options.expiresAt);
  } else {
    builder.setExpirationTime('5m');
  }
  return builder.sign(privateKey);
}

describe('Phase 6a - loadAuthConfig', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('returns undefined (+ one warning) when every AUTH_* variable is absent', () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    expect(loadAuthConfig(env())).toBeUndefined();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]?.[0]).toContain('bearer authentication is disabled');
  });

  it('treats empty/whitespace-only values as absent', () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    expect(
      loadAuthConfig(env({ AUTH_ISSUER: '  ', AUTH_AUDIENCE: '', AUTH_JWKS_URL: '\t' })),
    ).toBeUndefined();
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('fails closed in production when AUTH_* are entirely absent', () => {
    expect(() => loadAuthConfig(env({ NODE_ENV: 'production' }))).toThrow(AuthConfigError);
    expect(() => loadAuthConfig(env({ NODE_ENV: 'production' }))).toThrow(
      /required when NODE_ENV=production/,
    );
  });

  it.each([['AUTH_ISSUER'], ['AUTH_AUDIENCE'], ['AUTH_JWKS_URL']] as const)(
    'throws listing the missing variable(s) when only %s is unset',
    (missing) => {
      expect(() => loadAuthConfig(env({ ...VALID, [missing]: undefined }))).toThrow(
        new RegExp(missing),
      );
    },
  );

  it('throws for any subset (partial set is always fatal, even in development)', () => {
    expect(() => loadAuthConfig(env({ AUTH_ISSUER: ISSUER }))).toThrow(AuthConfigError);
    expect(() => loadAuthConfig(env({ AUTH_ISSUER: ISSUER, AUTH_AUDIENCE: AUDIENCE }))).toThrow(
      /missing: AUTH_JWKS_URL/,
    );
  });

  it('accepts a valid configuration and preserves values verbatim', () => {
    const config = loadAuthConfig(env(VALID));
    expect(config).toEqual({
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksUrl: JWKS,
      algorithms: ['RS256', 'ES256', 'PS256'],
      clockToleranceSeconds: 5,
      allowInsecureIssuer: false,
    });
  });

  it('accepts an audience with a path (RFC 8707 resource identifier)', () => {
    const config = loadAuthConfig(env({ ...VALID, AUTH_AUDIENCE: 'https://mcp.example.com/mcp' }));
    expect(config?.audience).toBe('https://mcp.example.com/mcp');
  });

  it('rejects an issuer with a fragment or query string', () => {
    expect(() => loadAuthConfig(env({ ...VALID, AUTH_ISSUER: `${ISSUER}/#frag` }))).toThrow(
      /fragment/,
    );
    expect(() => loadAuthConfig(env({ ...VALID, AUTH_ISSUER: `${ISSUER}/?x=1` }))).toThrow(
      /query string/,
    );
  });

  it('rejects a non-HTTPS issuer outside localhost (and accepts localhost)', () => {
    expect(() => loadAuthConfig(env({ ...VALID, AUTH_ISSUER: 'http://auth.example.com' }))).toThrow(
      /must use HTTPS/,
    );
    expect(loadAuthConfig(env({ ...VALID, AUTH_ISSUER: 'http://localhost:8080' }))?.issuer).toBe(
      'http://localhost:8080',
    );
    expect(loadAuthConfig(env({ ...VALID, AUTH_ISSUER: 'http://127.0.0.1:8080' }))?.issuer).toBe(
      'http://127.0.0.1:8080',
    );
    expect(() =>
      loadAuthConfig(env({ ...VALID, AUTH_JWKS_URL: 'http://auth.example.com/jwks.json' })),
    ).toThrow(/must use HTTPS/);
  });

  it('relaxes the HTTPS requirement only with AUTH_ALLOW_INSECURE_ISSUER=true', () => {
    const config = loadAuthConfig(
      env({ ...VALID, AUTH_ISSUER: 'http://auth.internal', AUTH_ALLOW_INSECURE_ISSUER: 'true' }),
    );
    expect(config?.issuer).toBe('http://auth.internal');
    expect(config?.allowInsecureIssuer).toBe(true);
  });

  it('parses AUTH_ALGORITHMS (default, explicit list, dedupe, trailing commas)', () => {
    expect(loadAuthConfig(env(VALID))?.algorithms).toEqual(['RS256', 'ES256', 'PS256']);
    expect(loadAuthConfig(env({ ...VALID, AUTH_ALGORITHMS: 'ES256,RS384' }))?.algorithms).toEqual([
      'ES256',
      'RS384',
    ]);
    expect(loadAuthConfig(env({ ...VALID, AUTH_ALGORITHMS: 'RS256,RS256,' }))?.algorithms).toEqual([
      'RS256',
    ]);
  });

  it.each([['HS256'], ['none'], ['A128CBC-HS256'], ['ES512,HS512'], ['not-an-alg']])(
    'refuses symmetric/none/unknown algorithm %s',
    (alg) => {
      expect(() => loadAuthConfig(env({ ...VALID, AUTH_ALGORITHMS: alg }))).toThrow(
        AuthConfigError,
      );
    },
  );

  it('parses AUTH_CLOCK_TOLERANCE_SECONDS (default, bounds, integer-only)', () => {
    expect(loadAuthConfig(env(VALID))?.clockToleranceSeconds).toBe(5);
    expect(
      loadAuthConfig(env({ ...VALID, AUTH_CLOCK_TOLERANCE_SECONDS: '0' }))?.clockToleranceSeconds,
    ).toBe(0);
    expect(
      loadAuthConfig(env({ ...VALID, AUTH_CLOCK_TOLERANCE_SECONDS: '300' }))?.clockToleranceSeconds,
    ).toBe(300);
    for (const bad of ['301', '-1', '2.5', 'abc']) {
      expect(() => loadAuthConfig(env({ ...VALID, AUTH_CLOCK_TOLERANCE_SECONDS: bad }))).toThrow(
        AuthConfigError,
      );
    }
  });
});

describe('Phase 6a - createAuthRuntime', () => {
  it('builds the RFC 9728 Protected Resource Metadata document at startup', async () => {
    const { runtime } = await makeRuntime();
    expect(runtime.protectedResourceMetadata).toEqual({
      resource: new URL(AUDIENCE).href,
      authorization_servers: [ISSUER],
      scopes_supported: [...AUTH_SCOPES],
      resource_name: 'queryguard-mcp',
    });
    expect(runtime.protectedResourceMetadataUrl).toBe(
      'https://mcp.example.com/.well-known/oauth-protected-resource',
    );
  });

  it('derives the path-aware well-known URL for an audience with a path', () => {
    const runtime = createAuthRuntime(
      {
        issuer: ISSUER,
        audience: 'https://mcp.example.com/mcp',
        jwksUrl: JWKS,
        algorithms: ['RS256'],
        clockToleranceSeconds: 5,
        allowInsecureIssuer: false,
      },
      { keySet: createLocalJWKSet({ keys: [] }) },
    );
    expect(runtime.protectedResourceMetadataUrl).toBe(
      'https://mcp.example.com/.well-known/oauth-protected-resource/mcp',
    );
    expect(runtime.protectedResourceMetadata.resource).toBe('https://mcp.example.com/mcp');
  });

  it('verifies a well-formed RS256 token and shapes AuthInfo (token never carried)', async () => {
    const { runtime, privateKey } = await makeRuntime();
    const token = await buildToken(privateKey, { client_id: 'my-client' });
    const info = await runtime.verifyAccessToken(token);
    expect(info.token).toBe('redacted');
    expect(info.clientId).toBe('my-client');
    expect(info.scopes).toEqual(['schema:read', 'query:execute']);
    expect(info.expiresAt).toBeTypeOf('number');
    expect(Math.abs((info.expiresAt ?? 0) - Date.now() / 1000)).toBeLessThan(400);
    expect(info.resource?.href).toBe(new URL(AUDIENCE).href);
    expect(info.extra).toEqual({ sub: 'alice' });
  });

  it('derives clientId from azp, then sub, when client_id is absent', async () => {
    const { runtime, privateKey } = await makeRuntime();
    const withAzp = await runtime.verifyAccessToken(
      await buildToken(privateKey, { azp: 'azp-client' }),
    );
    expect(withAzp.clientId).toBe('azp-client');
    const withNeither = await runtime.verifyAccessToken(await buildToken(privateKey));
    expect(withNeither.clientId).toBe('alice');
  });

  it('parses scopes from `scope` (string) and `scp` (string or array), merging and deduping', async () => {
    const { runtime, privateKey } = await makeRuntime();
    const both = await runtime.verifyAccessToken(
      await buildToken(privateKey, { scope: 'a b', scp: ['b', 'c'] }),
    );
    expect(both.scopes).toEqual(['a', 'b', 'c']);
    const scpString = await runtime.verifyAccessToken(await buildToken(privateKey, { scp: 'x y' }));
    expect(scpString.scopes).toEqual(['schema:read', 'query:execute', 'x', 'y']);
  });

  it('rejects a token from a different issuer', async () => {
    const { runtime, privateKey } = await makeRuntime();
    const token = await buildToken(privateKey, {}, {}, { issuer: 'https://evil.example.com' });
    await expectInvalidToken(runtime.verifyAccessToken(token));
  });

  it('rejects a token for a different audience', async () => {
    const { runtime, privateKey } = await makeRuntime();
    const token = await buildToken(privateKey, {}, {}, { audience: 'https://other.example.com' });
    await expectInvalidToken(runtime.verifyAccessToken(token));
  });

  it('rejects an expired token (beyond the clock tolerance)', async () => {
    const { runtime, privateKey } = await makeRuntime();
    const past = Math.floor(Date.now() / 1000) - 3600;
    const token = await buildToken(privateKey, {}, {}, { expiresAt: past });
    await expectInvalidToken(runtime.verifyAccessToken(token));
  });

  it('rejects a token without sub or without exp', async () => {
    const { runtime, privateKey } = await makeRuntime();
    const noSub = await new SignJWT({ scope: 'schema:read' })
      .setProtectedHeader({ alg: 'RS256', kid: KID })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(privateKey);
    await expectInvalidToken(runtime.verifyAccessToken(noSub));
    const noExp = await new SignJWT({ sub: 'alice', scope: 'schema:read' })
      .setProtectedHeader({ alg: 'RS256', kid: KID })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .sign(privateKey);
    await expectInvalidToken(runtime.verifyAccessToken(noExp));
  });

  it('rejects a token signed with a different key', async () => {
    const { runtime } = await makeRuntime();
    const intruder = await generateKeyPair('RS256');
    const token = await new SignJWT({ sub: 'alice', scope: 'schema:read' })
      .setProtectedHeader({ alg: 'RS256', kid: KID })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(intruder.privateKey);
    await expectInvalidToken(runtime.verifyAccessToken(token));
  });

  it('rejects an HS256 token even though one is in scope of some callers', async () => {
    const { runtime } = await makeRuntime();
    const secret = 'h'.repeat(48);
    const token = await new SignJWT({ sub: 'alice', scope: 'schema:read' })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(new TextEncoder().encode(secret));
    await expectInvalidToken(runtime.verifyAccessToken(token));
  });
});
