import { pino } from 'pino';
import { createHttpApp } from './http.js';

const logger = pino();
const port = Number(process.env.PORT ?? 3000);
const app = createHttpApp();

app.server.listen(port, () => {
  logger.info({ port }, 'queryguard-mcp listening');
});

const shutdown = (signal: 'SIGINT' | 'SIGTERM'): void => {
  logger.info({ signal }, 'shutdown requested');
  app.server.close(() => {
    void (async () => {
      try {
        await app.close();
        process.exit(0);
      } catch (error) {
        logger.error({ error }, 'shutdown failed');
        process.exit(1);
      }
    })();
  });
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
