import { pino } from 'pino';

export const logger = pino({
  name: 'queryguard-mcp',
  level: process.env.LOG_LEVEL ?? 'info',
});
