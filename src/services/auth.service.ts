import { SafeUser, userRepository } from "../repositories/user.repository.js";
import { refreshTokenRepository } from "../repositories/refresh-token.repository.js";
import { rbacRepository } from "../repositories/rbac.repository.js";
import { passwordResetRepository } from "../repositories/password-reset.repository.js";
import { rateLimiterService } from "./rate-limiter.service.js";
import { CryptoUtils } from "../utils/crypto.js";
import { JwtUtils } from "../utils/jwt.js";
import { AppError } from "../utils/errors.js";
import { config } from "../config/index.js";
import { redis } from "../db/redis.js";
import crypto from "node:crypto";

// For Zod inputs
import { z } from "zod";
import { tokenUtils } from "../utils/token.js";
import { EmailProducer } from "../queues/mail.queue.js";

export const RegisterSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8).max(128),
});

export const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8).max(128),
});

export const ForgotPasswordSchema = z.object({
  email: z.string().email(),
});

export const ResetPasswordSchema = z.object({
  token: z.string().min(1),
  password: z.string().min(8).max(128),
});

export type RegisterInput = z.infer<typeof RegisterSchema>;
export type LoginInput = z.infer<typeof LoginSchema>;
export type ForgotPasswordInput = z.infer<typeof ForgotPasswordSchema>;
export type ResetPasswordInput = z.infer<typeof ResetPasswordSchema>;

export interface AuthTokens {
  accessToken: string;
  refreshToken: string; // the raw unhashed generator token string
  user: SafeUser;
}

export class AuthService {
  /**
   * Registers a new user. Performs initial bcrypt hashing.
   */
  public async register(input: RegisterInput): Promise<SafeUser> {
    const existing = await userRepository.findByEmail(input.email);
    if (existing) {
      // Prevent enumeration: pretend creation was successful
      return {
        id: crypto.randomUUID(),
        email: input.email,
        mfa_enabled: false,
        is_verified: false,
        created_at: new Date(),
        updated_at: new Date(),
      };
    }

    const password_hash = await CryptoUtils.hashPassword(input.password);
    
    // Wrapped purely in User shape
    const newUser = await userRepository.create({
      email: input.email,
      password_hash,
      mfa_enabled: false,
    });

    const token = await tokenUtils.generateVerificationToken(newUser.id, newUser.email);

    await EmailProducer.addVerificationEmail(newUser.email, token);

    return userRepository.constructor.prototype.constructor.toSafeUser(newUser);
  }

  public async verifyUser(userId: string): Promise<void> {
    const user = await userRepository.findById(userId);

    if (!user) {
      throw AppError.notFound("User not found");
    }

    if (user.is_verified) {
      // Idempotency check: don't update if already verified
      return;
    }

    await userRepository.updateVerificationStatus(userId, true);
  }

  /**
   * Complex pipeline for user login satisfying constraints:
   * RateLimit -> Core Auth -> (MFA later via controller) -> RBAC -> Tokens
   */
  public async login(
    input: LoginInput,
    ipAddress: string
  ): Promise<AuthTokens> {
    // 1. Fetch User & Identity Check
    const user = await userRepository.findByEmail(input.email);
    
    // Mitigate timing attacks by always attempting a bcrypt hash compare regardless
    let matched = false;
    if (user) {
      matched = await CryptoUtils.comparePassword(
        input.password,
        user.password_hash
      );
    } else {
      // Run generic compare to consume comparable CPU time
      await CryptoUtils.hashPassword(input.password);
    }

    if (!user || !matched) {
      throw AppError.forbidden("Invalid Credentials");
    }

    if (!user.is_verified) {
      throw AppError.forbidden("Invalid Credentials");
    }

    // 2. Obtain User Roles AND Permissions inside unified sweep
    const { roles, permissions } = await rbacRepository.getUserRolesAndPermissions(user.id);

    // 4. Token generation block 
    // Usually MFA requirement logic halts standard token issuance here,
    // sending temporary status demanding MFA submission. Handled based on user schema.
    const mfaPassed = !user.mfa_enabled;

    // Access token formulation
    const accessToken = await JwtUtils.signAccessToken({
      userId: user.id,
      roles,
      permissions,
      mfaPassed,
      isVerified: user.is_verified,
    });

    // Refresh token provisioning -> hashing it immediately, then persisting the hash.
    const rawRefreshToken = CryptoUtils.generateRefreshToken();
    const tokenHash = CryptoUtils.hashRefreshToken(rawRefreshToken);
    const expiresAt = new Date(Date.now() + config.JWT_REFRESH_TOKEN_TTL * 1000);

    await refreshTokenRepository.create({
      user_id: user.id,
      token_hash: tokenHash,
      expires_at: expiresAt,
    });

    const safeUser = userRepository.constructor.prototype.constructor.toSafeUser(user);

    return {
      accessToken,
      refreshToken: rawRefreshToken, // Clear-text token is given back strictly ONCE to the controller
      user: safeUser,
    };
  }

  /**
   * Refreshes JWT session ensuring tokens are single-use heavily restricted objects
   */
  public async refresh(rawRefreshToken: string): Promise<Pick<AuthTokens, "accessToken" | "refreshToken">> {
    const hash = CryptoUtils.hashRefreshToken(rawRefreshToken);
    const storedToken = await refreshTokenRepository.findActiveToken(hash);

    if (!storedToken) {
      // Security standard: If a recycled token is presented, block/revoke others to curb malicious reuse.
      // But for pure "not found" / exact reuse detection, ideally we revoke everything. This prompt specifies "single-use". 
      // If we do single-use correctly, reused tokens will be flagged "revoked=true" inherently on second use.
      const reusedToken = await refreshTokenRepository.findByHash(hash);
      if (reusedToken && reusedToken.revoked) {
         // Suspected replay, revoke all legitimate sessions
         await refreshTokenRepository.revokeAllForUser(reusedToken.user_id);
      }
      throw AppError.unauthorized("Expired or invalid refresh token");
    }

    // 1. Immediately revoke the old token guaranteeing single-use
    await refreshTokenRepository.revokeById(storedToken.id);

    // 2. Obtain relevant updated identity blocks
    const user = await userRepository.findById(storedToken.user_id);
    if (!user) throw AppError.unauthorized("Invalid user");

    const { roles, permissions } = await rbacRepository.getUserRolesAndPermissions(storedToken.user_id);
    
    const newAccessToken = await JwtUtils.signAccessToken({
      userId: user.id,
      roles,
      permissions,
      mfaPassed: !user.mfa_enabled,
      isVerified: user.is_verified,
    });

    // 3. Provision fully new rotating refresh token
    const newRawRefreshToken = CryptoUtils.generateRefreshToken();
    const newHash = CryptoUtils.hashRefreshToken(newRawRefreshToken);
    const expiresAt = new Date(Date.now() + config.JWT_REFRESH_TOKEN_TTL * 1000);

    await refreshTokenRepository.create({
      user_id: user.id,
      token_hash: newHash,
      expires_at: expiresAt,
    });

    return {
      accessToken: newAccessToken,
      refreshToken: newRawRefreshToken
    };
  }

  /**
   * Broad sweep revocation to kill sessions cross-architecture PG+Redis
   */
  public async logout(accessToken: string, userId: string, rawRefreshToken?: string): Promise<void> {
    // 1. Set Access Token explicit blocklist
    const hashAccess = crypto.createHash("sha256").update(accessToken).digest("hex");
    // Only lock up to theoretical token maximum lifespan saving Redis cache memory (TTL defined natively)
    await redis.set(`bl:${hashAccess}`, "1", "EX", config.JWT_ACCESS_TOKEN_TTL);

    // 2. Optionally revoke the active single-use refresh token, OR entirely kill all of this user's active refreshes.
    if (rawRefreshToken) {
      const hashRefresh = CryptoUtils.hashRefreshToken(rawRefreshToken);
      await refreshTokenRepository.revokeByHash(hashRefresh);
    } else {
      await refreshTokenRepository.revokeAllForUser(userId);
    }
  }

  /**
   * Generates a password reset token and queues an email if the user exists.
   * Generic response is returned to prevent email enumeration.
   */
  public async forgotPassword(input: ForgotPasswordInput): Promise<void> {
    const user = await userRepository.findByEmail(input.email);
    if (!user) {
      // Return early to prevent enumeration, but do nothing (pretend it's sent)
      return;
    }

    const rawToken = CryptoUtils.generateRandomToken(32);
    const tokenHash = CryptoUtils.hashToken(rawToken);
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000); // 15 minutes

    await passwordResetRepository.create({
      user_id: user.id,
      token_hash: tokenHash,
      expires_at: expiresAt,
    });

    await EmailProducer.addPasswordResetEmail(user.email, rawToken);
  }

  /**
   * Validates the reset token and updates the user's password.
   * Also revokes all active refresh tokens for the user as a security measure.
   */
  public async resetPassword(input: ResetPasswordInput): Promise<void> {
    const tokenHash = CryptoUtils.hashToken(input.token);
    const resetRecord = await passwordResetRepository.findValidToken(tokenHash);

    if (!resetRecord) {
      throw AppError.badRequest("Invalid or expired reset token");
    }

    // 1. Update password
    const passwordHash = await CryptoUtils.hashPassword(input.password);
    await userRepository.updatePassword(resetRecord.user_id, passwordHash);

    // 2. Mark token as used
    await passwordResetRepository.markAsUsed(resetRecord.id);

    // 3. Revoke all refresh tokens (Security best practice: kill sessions after password change)
    await refreshTokenRepository.revokeAllForUser(resetRecord.user_id);
  }
}

export const authService = new AuthService();
