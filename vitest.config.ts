import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    projects: [
      {
        extends: true,
        test: {
          name: 'unit',
          include: ['tests/unit/**/*.test.ts'],
          environment: 'node',
        },
      },
      {
        extends: true,
        test: {
          name: 'integration',
          include: ['tests/integration/**/*.test.ts'],
          environment: 'node',
          // Integration files share one Postgres; pg_stat_activity/pg_cursors
          // assertions are cluster-wide, so files run sequentially to keep
          // them deterministic (parallel forks produced spurious idle-in-
          // transaction counts).
          fileParallelism: false,
        },
      },
    ],
  },
});
