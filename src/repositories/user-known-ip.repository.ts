import { PoolClient } from "pg";
import { BaseRepository } from "./base.repository.js";

export interface UserKnownIp {
  id: string;
  user_id: string;
  ip_address: string;
  last_seen_at: Date;
  created_at: Date;
}

export class UserKnownIpRepository extends BaseRepository {
  /**
   * Checks if an IP is already known for this user
   */
  public async hasIp(
    userId: string,
    ipAddress: string,
    client?: PoolClient
  ): Promise<boolean> {
    const query = `
      SELECT id
      FROM user_known_ips
      WHERE user_id = $1 AND ip_address = $2
      LIMIT 1;
    `;
    const record = await this.queryOne<{ id: string }>(query, [userId, ipAddress], client);
    return !!record;
  }

  /**
   * Adds a new known IP or updates the last_seen_at if it already exists
   */
  public async addIp(
    userId: string,
    ipAddress: string,
    client?: PoolClient
  ): Promise<void> {
    const query = `
      INSERT INTO user_known_ips (user_id, ip_address)
      VALUES ($1, $2)
      ON CONFLICT (user_id, ip_address) 
      DO UPDATE SET last_seen_at = NOW();
    `;
    await this.query(query, [userId, ipAddress], client);
  }
}

export const userKnownIpRepository = new UserKnownIpRepository();
