import { PoolClient } from "pg";
import { BaseRepository } from "./base.repository.js";

// Typed Return Shape for User
export interface User {
  id: string; // uuid
  email: string;
  password_hash: string;
  mfa_enabled: boolean;
  is_verified: boolean;
  mfa_secret: string | null;
  created_at: Date;
  updated_at: Date;
}

// Typed shape discarding sensitive fields
export interface SafeUser {
  id: string;
  email: string;
  mfa_enabled: boolean;
  is_verified: boolean;
  created_at: Date;
  updated_at: Date;
}

export interface CreateUserDTO {
  email: string;
  password_hash: string;
  mfa_enabled?: boolean;
  is_verified?: boolean;
  mfa_secret?: string | null;
}

export class UserRepository extends BaseRepository {
  /**
   * Seek a user exact match by email
   */
  public async findByEmail(
    email: string,
    client?: PoolClient
  ): Promise<User | null> {
    const query = `
      SELECT id, email, password_hash, mfa_enabled, is_verified, mfa_secret, created_at, updated_at
      FROM users
      WHERE email = $1
      LIMIT 1;
    `;
    return this.queryOne<User>(query, [email], client);
  }

  /**
   * Seek a user exact match by their unique UUID
   */
  public async findById(id: string, client?: PoolClient): Promise<User | null> {
    const query = `
      SELECT id, email, password_hash, mfa_enabled, is_verified, mfa_secret, created_at, updated_at
      FROM users
      WHERE id = $1
      LIMIT 1;
    `;
    return this.queryOne<User>(query, [id], client);
  }

  /**
   * Inserts a new user record into the database
   */
  public async create(
    userDTO: CreateUserDTO,
    client?: PoolClient
  ): Promise<User> {
    const query = `
      INSERT INTO users (email, password_hash, mfa_enabled, is_verified, mfa_secret)
      VALUES ($1, $2, $3, $4, $5)
      RETURNING id, email, password_hash, mfa_enabled, is_verified, mfa_secret, created_at, updated_at;
    `;
    const params = [
      userDTO.email,
      userDTO.password_hash,
      userDTO.mfa_enabled ?? false,
      userDTO.is_verified ?? false,
      userDTO.mfa_secret ?? null,
    ];
    const user = await this.queryOne<User>(query, params, client);
    if (!user) throw new Error("Failed to create user");
    return user;
  }

  /**
   * Toggles or updates the MFA settings for a specific user
   */
  public async updateMfa(
    id: string,
    mfaEnabled: boolean,
    mfaSecret: string | null,
    client?: PoolClient
  ): Promise<User> {
    const query = `
      UPDATE users 
      SET 
        mfa_enabled = $2, 
        mfa_secret = $3, 
        updated_at = NOW()
      WHERE id = $1
      RETURNING id, email, password_hash, mfa_enabled, is_verified, mfa_secret, created_at, updated_at;
    `;
    const params = [id, mfaEnabled, mfaSecret];
    const user = await this.queryOne<User>(query, params, client);
    if (!user) throw new Error("User not found or update failed");
    return user;
  }

  /**
   * Strip sensitive fields helper yielding a safe object ready to be sent to consumers
   */
  public static toSafeUser(user: User): SafeUser {
    return {
      id: user.id,
      email: user.email,
      mfa_enabled: user.mfa_enabled,
      is_verified: user.is_verified,
      created_at: user.created_at,
      updated_at: user.updated_at,
    };
  }

  public async updateVerificationStatus(id: string, status: boolean, client?: PoolClient): Promise <User>{
  const query = `
    UPDATE users
    SET
      is_verified = $2
    WHERE id = $1
    RETURNING id, email, password_hash, mfa_enabled, is_verified, mfa_secret, created_at, updated_at;
    `

    const params = [id, status];
    const user = await this.queryOne<User>(query, params, client)
    if (!user) throw new Error("User not found or update failed");
    return user;
}
  public async updatePassword(
    id: string,
    passwordHash: string,
    client?: PoolClient
  ): Promise<User> {
    const query = `
      UPDATE users 
      SET 
        password_hash = $2, 
        updated_at = NOW()
      WHERE id = $1
      RETURNING id, email, password_hash, mfa_enabled, is_verified, mfa_secret, created_at, updated_at;
    `;
    const params = [id, passwordHash];
    const user = await this.queryOne<User>(query, params, client);
    if (!user) throw new Error("User not found or update failed");
    return user;
  }
}



export const userRepository = new UserRepository();
