import { PoolClient } from "pg";
import { BaseRepository } from "./base.repository.js";

export interface PasswordReset {
  id: string;
  user_id: string;
  token_hash: string;
  expires_at: Date;
  used: boolean;
  created_at: Date;
}

export interface CreatePasswordResetDTO {
  user_id: string;
  token_hash: string;
  expires_at: Date;
}

export class PasswordResetRepository extends BaseRepository {
  /**
   * Inserts a new password reset record.
   */
  public async create(
    dto: CreatePasswordResetDTO,
    client?: PoolClient
  ): Promise<PasswordReset> {
    const query = `
      INSERT INTO password_resets (user_id, token_hash, expires_at)
      VALUES ($1, $2, $3)
      RETURNING id, user_id, token_hash, expires_at, used, created_at;
    `;
    const params = [dto.user_id, dto.token_hash, dto.expires_at];
    const record = await this.queryOne<PasswordReset>(query, params, client);
    if (!record) throw new Error("Failed to create password reset record");
    return record;
  }

  /**
   * Finds a valid (not used, not expired) password reset record by token hash.
   */
  public async findValidToken(
    tokenHash: string,
    client?: PoolClient
  ): Promise<PasswordReset | null> {
    const query = `
      SELECT id, user_id, token_hash, expires_at, used, created_at
      FROM password_resets
      WHERE token_hash = $1 
        AND used = FALSE 
        AND expires_at > NOW()
      LIMIT 1;
    `;
    return this.queryOne<PasswordReset>(query, [tokenHash], client);
  }

  /**
   * Marks a password reset token as used.
   */
  public async markAsUsed(id: string, client?: PoolClient): Promise<void> {
    const query = `
      UPDATE password_resets
      SET used = TRUE
      WHERE id = $1;
    `;
    await this.query(query, [id], client);
  }

  /**
   * Invalidates all existing tokens for a specific user (optional security measure).
   */
  public async invalidateAllForUser(userId: string, client?: PoolClient): Promise<void> {
    const query = `
      UPDATE password_resets
      SET used = TRUE
      WHERE user_id = $1 AND used = FALSE;
    `;
    await this.query(query, [userId], client);
  }
}

export const passwordResetRepository = new PasswordResetRepository();
