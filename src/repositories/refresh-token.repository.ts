import { PoolClient } from "pg";
import { BaseRepository } from "./base.repository.js";

// Typed Return Shape for Refresh Token
export interface RefreshToken {
  id: string; // uuid
  user_id: string; // uuid
  token_hash: string;
  expires_at: Date;
  revoked: boolean;
  created_at: Date;
}

export interface CreateRefreshTokenDTO {
  user_id: string;
  token_hash: string;
  expires_at: Date;
}

export class RefreshTokenRepository extends BaseRepository {
  /**
   * Retrieve an active (non-revoked, non-expired) refresh token by its crypto hash
   */
  public async findActiveToken(
    tokenHash: string,
    client?: PoolClient
  ): Promise<RefreshToken | null> {
    const query = `
      SELECT id, user_id, token_hash, expires_at, revoked, created_at
      FROM refresh_tokens
      WHERE token_hash = $1
        AND revoked = FALSE
        AND expires_at > NOW()
      LIMIT 1;
    `;
    return this.queryOne<RefreshToken>(query, [tokenHash], client);
  }

  /**
   * Find any refresh token by its hash, regardless of status
   */
  public async findByHash(
    tokenHash: string,
    client?: PoolClient
  ): Promise<RefreshToken | null> {
    const query = `
      SELECT id, user_id, token_hash, expires_at, revoked, created_at
      FROM refresh_tokens
      WHERE token_hash = $1
      LIMIT 1;
    `;
    return this.queryOne<RefreshToken>(query, [tokenHash], client);
  }

  /**
   * Log a new refresh token entry against a user
   */
  public async create(
    tokenDTO: CreateRefreshTokenDTO,
    client?: PoolClient
  ): Promise<RefreshToken> {
    const query = `
      INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
      VALUES ($1, $2, $3)
      RETURNING id, user_id, token_hash, expires_at, revoked, created_at;
    `;
    const params = [
      tokenDTO.user_id,
      tokenDTO.token_hash,
      tokenDTO.expires_at,
    ];
    const token = await this.queryOne<RefreshToken>(query, params, client);
    if (!token) throw new Error("Failed to create refresh token");
    return token;
  }

  /**
   * Revokes a specific token by its hash
   */
  public async revokeByHash(
    tokenHash: string,
    client?: PoolClient
  ): Promise<void> {
    const query = `
      UPDATE refresh_tokens
      SET revoked = TRUE
      WHERE token_hash = $1;
    `;
    await this.query(query, [tokenHash], client);
  }

  /**
   * Revokes a specific token by its primary key ID
   */
  public async revokeById(id: string, client?: PoolClient): Promise<void> {
    const query = `
      UPDATE refresh_tokens
      SET revoked = TRUE
      WHERE id = $1;
    `;
    await this.query(query, [id], client);
  }

  /**
   * Blanket revoke all valid tokens for a given user. Suitable for complete logout or password resets.
   */
  public async revokeAllForUser(
    userId: string,
    client?: PoolClient
  ): Promise<void> {
    const query = `
      UPDATE refresh_tokens
      SET revoked = TRUE
      WHERE user_id = $1 AND revoked = FALSE;
    `;
    await this.query(query, [userId], client);
  }
}

export const refreshTokenRepository = new RefreshTokenRepository();
