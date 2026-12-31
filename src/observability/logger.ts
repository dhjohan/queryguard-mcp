import { pino } from 'pino';

/** Keys whose values are never logged in clear text (defense in depth). */
const REDACT_PATHS = [
  'authorization',
  'token',
  'accessToken',
  'access_token',
  'password',
  'secret',
  'connectionString',
  'DATABASE_URL',
  'MRTR_HMAC_SECRET',
  'METRICS_TOKEN',
] as const;

export const logger = pino({
  name: 'queryguard-mcp',
  level: process.env.LOG_LEVEL ?? 'info',
  redact: {
    paths: [...REDACT_PATHS],
    censor: '[redacted]',
  },
});

/** Separate instance for the audit stream: audit records must not be dropped by LOG_LEVEL. */
export const auditLogger = pino({
  name: 'queryguard-audit',
  level: 'info',
  redact: {
    paths: [...REDACT_PATHS],
    censor: '[redacted]',
  },
});
