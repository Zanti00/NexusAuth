import { User } from "../repositories/user.repository.js";
import { refreshTokenRepository } from "../repositories/refresh-token.repository.js";
import { JwtUtils } from "../utils/jwt.js";
import { CryptoUtils } from "../utils/crypto.js";
import { config } from "../config/index.js";
import crypto from "node:crypto";


export interface TokenProvision {
  accessToken: string;
  refreshToken: string; // raw
}

export class TokenService {
  /**
   * Generates a converged access token for any login path
   */
  public async signAccessToken(
    user: User,
    roles: string[],
    permissions: string[],
  ): Promise<string> {
    return JwtUtils.signAccessToken({
      userId: user.id,
      roles,
      permissions,
      isVerified: user.is_verified,
    });
  }

  /**
   * Generates and persists a new rotating refresh token
   */
  public async createRefreshToken(
    userId: string,
  ): Promise<{ rawToken: string; expiresAt: Date }> {
    const rawToken = CryptoUtils.generateRefreshToken();
    const tokenHash = CryptoUtils.hashRefreshToken(rawToken);
    const expiresAt = new Date(
      Date.now() + config.JWT_REFRESH_TOKEN_TTL * 1000,
    );

    await refreshTokenRepository.create({
      user_id: userId,
      token_hash: tokenHash,
      expires_at: expiresAt,
    });

    return { rawToken, expiresAt };
  }

  /**
   * Generates a temporary MFA token for the second step of authentication.
   */
  public async generateMfaToken(userId: string): Promise<string> {
    const jti = crypto.randomUUID();
    return JwtUtils.signMfaToken({
      userId,
      mfaRequired: true,
      jti,
    });
  }

  /**
   * Combined helper for fresh identity provisioning
   */
  public async provisionTokens(
    user: User,
    roles: string[],
    permissions: string[],
  ): Promise<TokenProvision> {
    const accessToken = await this.signAccessToken(user, roles, permissions);
    const { rawToken } = await this.createRefreshToken(user.id);

    return {
      accessToken,
      refreshToken: rawToken,
    };
  }
}

export const tokenService = new TokenService();
