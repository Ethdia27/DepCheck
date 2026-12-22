import { fileURLToPath } from 'node:url';
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import pg from 'pg';
import * as schema from './schema.js';

export type Database = NodePgDatabase<typeof schema>;

export function openPool(url: string): pg.Pool {
  return new pg.Pool({ connectionString: url, max: 20 });
}

export const createDatabase = (pool: pg.Pool): Database => drizzle(pool, { schema });

/** Applies pending migrations. An advisory lock keeps replicas from racing. */
export async function migrateDatabase(pool: pg.Pool): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query('select pg_advisory_lock(727401)');
    await migrate(drizzle(client), {
      migrationsFolder: fileURLToPath(new URL('../drizzle', import.meta.url)),
    });
  } finally {
    await client.query('select pg_advisory_unlock(727401)').catch(() => {});
    client.release();
  }
}
