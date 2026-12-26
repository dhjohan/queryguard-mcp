import { checkPoolHealth, createDbPool } from './db/pool.js';
import { createHttpApp } from './http.js';
import { logger } from './observability/logger.js';

const port = Number(process.env.PORT ?? 3000);
const databaseUrl = process.env.DATABASE_URL;
const pool = databaseUrl ? createDbPool(databaseUrl) : undefined;

if (!pool) {
  logger.warn('DATABASE_URL is not set; /readyz will report not_ready');
}

const app = createHttpApp(pool ? { readinessCheck: () => checkPoolHealth(pool) } : {});

app.server.listen(port, () => {
  logger.info({ port }, 'queryguard-mcp listening');
});

const shutdown = (signal: 'SIGINT' | 'SIGTERM'): void => {
  logger.info({ signal }, 'shutdown requested');
  app.server.close(() => {
    void (async () => {
      try {
        await app.close();
        if (pool) {
          await pool.end();
        }
        process.exit(0);
      } catch (error) {
        logger.error({ err: error }, 'shutdown failed');
        process.exit(1);
      }
    })();
  });
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
