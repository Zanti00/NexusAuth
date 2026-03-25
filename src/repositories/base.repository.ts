import { Pool, PoolClient, QueryResultRow } from "pg";
import { db } from "../db/index.js";

/**
 * Base database query helpers providing common querying utilities and transaction management.
 */
export class BaseRepository {
  protected readonly pool: Pool;

  constructor(pool: Pool = db) {
    this.pool = pool;
  }

  /**
   * Executes a database query and returns all matching rows.
   * @param text The SQL query string
   * @param params Parameters for the query
   * @param client Optional client if running within a transaction
   * @returns Array of typed rows
   */
  protected async query<T extends QueryResultRow = any>(
    text: string,
    params?: any[],
    client?: PoolClient
  ): Promise<T[]> {
    const executor = client ?? this.pool;
    const result = await executor.query<T>(text, params);
    return result.rows;
  }

  /**
   * Executes a query and returns cautiously the first row, or null if none found.
   * @param text The SQL query string
   * @param params Parameters for the query
   * @param client Optional client if running within a transaction
   * @returns A single typed row or null
   */
  protected async queryOne<T extends QueryResultRow = any>(
    text: string,
    params?: any[],
    client?: PoolClient
  ): Promise<T | null> {
    const rows = await this.query<T>(text, params, client);
    return rows[0] ?? null;
  }

  /**
   * Executes a callback within a managed database transaction.
   * @param callback Function receiving the transactional PoolClient
   * @returns The result from the callback
   */
  public async transaction<T>(
    callback: (client: PoolClient) => Promise<T>
  ): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const result = await callback(client);
      await client.query("COMMIT");
      return result;
    } catch (e) {
      await client.query("ROLLBACK");
      throw e;
    } finally {
      client.release();
    }
  }
}
