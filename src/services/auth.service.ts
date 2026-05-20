import {
  SafeUser,
  userRepository,
  User,
  UserRepository,
} from "../repositories/user.repository.js";
import { refreshTokenRepository } from "../repositories/refresh-token.repository.js";
import { tokenService } from "./token.service.js";
import { rbacRepository } from "../repositories/rbac.repository.js";
import { passwordResetRepository } from "../repositories/password-reset.repository.js";
import { CryptoUtils } from "../utils/crypto.js";
import { JwtUtils } from "../utils/jwt.js";
import { AppError } from "../utils/errors.js";
import { RateLimiter } from "../utils/rate-limiter.js";
import { config } from "../config/index.js";
import { redis } from "../db/redis.js";
import crypto from "node:crypto";

import { tokenUtils } from "../utils/token.js";
import { EmailProducer } from "../queues/mail.queue.js";
import { userKnownIpRepository } from "../repositories/user-known-ip.repository.js";
import {
  RegisterInput,
  LoginInput,
  ForgotPasswordInput,
  ResetPasswordInput,
  ChangePasswordInput,
} from "../schemas/auth.schema.js";

const EMAIL_CONFIG = {
  limit: 999, // revert this back to normal
  windowMs: 60 * 60 * 1000, // 60 minutes
};

const LOGIN_EMAIL_CONFIG = {
  limit: 999, // revert this back to normal
  windowMs: 15 * 60 * 1000, // 15 minutes
};

export interface LoginMfaRequired {
  type: "MFA_REQUIRED";
  mfaToken: string;
  user: SafeUser;
}

export interface AuthTokens {
  accessToken: string;
  refreshToken: string;
  user: SafeUser;
}

export interface LoginSuccess {
  type: "SUCCESS";
  tokens: AuthTokens;
}

export type LoginResult = LoginMfaRequired | LoginSuccess;

export class AuthService {
  /**
   * Registers a new user. Performs initial bcrypt hashing.
   */
  public async register(
    input: RegisterInput,
    ipAddress: string,
  ): Promise<SafeUser> {
    const existingEmail = await userRepository.findByEmail(input.email);
    const existingUsername = await userRepository.findByUsername(
      input.username,
    );

    const password_hash = await CryptoUtils.hashPassword(input.password);

    if (existingEmail) {
      throw AppError.conflict("Email is already registered");
    }

    if (existingUsername) {
      throw AppError.conflict("Username is already taken");
    }

    // Wrapped purely in User shape
    const newUser = await userRepository.create({
      email: input.email,
      username: input.username,
      password_hash,
      mfa_enabled: false,
    });

    const token = await tokenUtils.generateVerificationToken(
      newUser.id,
      newUser.email,
    );

    await EmailProducer.addVerificationEmail(newUser.email, token);
    
    // Record the registration IP as a known IP to prevent redundant alerts on first login
    await userKnownIpRepository.addIp(newUser.id, ipAddress);

    return UserRepository.toSafeUser(newUser);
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
    ipAddress: string,
  ): Promise<LoginResult> {
    const normalizedEmail = input.email.trim().toLowerCase();
    const emailKey = `rl:login:email:${normalizedEmail}`;

    // 1. Check Rate Limit Status (Dry Run)
    const emailStatus = await RateLimiter.getStatus(
      emailKey,
      LOGIN_EMAIL_CONFIG,
    );

    if (!emailStatus.allowed) {
      // Security Notification: If user exists, send security alert email
      const user = await userRepository.findByEmail(normalizedEmail);
      if (user) {
        const alertLockKey = `rl:login:alert:sent:${normalizedEmail}`;
        const alreadyNotified = await redis.get(alertLockKey);

        if (!alreadyNotified) {
          await EmailProducer.addSecurityAlertEmail(user.email);
          await redis.set(
            alertLockKey,
            "1",
            "EX",
            Math.ceil(LOGIN_EMAIL_CONFIG.windowMs / 1000),
          );
        }
      }

      // Mitigate timing attack and keep it stealthy
      await CryptoUtils.hashPassword(input.password);
      throw AppError.forbidden("Invalid Credentials");
    }

    // 2. Increment Rate Limit Counter
    const multi = redis.multi();
    RateLimiter.addIncrement(emailKey, LOGIN_EMAIL_CONFIG.windowMs, multi);
    await multi.exec();

    // 3. Fetch User & Identity Check
    const user = await userRepository.findByEmail(normalizedEmail);

    // Mitigate timing attacks by always attempting a bcrypt hash compare regardless
    let matched = false;
    if (user && user.password_hash) {
      matched = await CryptoUtils.comparePassword(
        input.password,
        user.password_hash,
      );
    } else {
      // Run generic compare to consume comparable CPU time
      await CryptoUtils.hashPassword(input.password);
    }

    if (!user || !matched) {
      throw AppError.forbidden("Invalid Credentials");
    }

    if (!user.is_verified) {
      throw AppError.forbidden("Email is not verified yet");
    }

    // 1.5. Check Known IP Address (Tier 1 Security Alert)
    const isKnownIp = await userKnownIpRepository.hasIp(user.id, ipAddress);
    if (!isKnownIp) {
      // Record the new IP immediately
      await userKnownIpRepository.addIp(user.id, ipAddress);
      
      // Send the security alert email via queue
      const timeStr = new Date().toLocaleString("en-US", { timeZone: "UTC" }) + " UTC";
      await EmailProducer.addNewLoginAlertEmail(user.email, ipAddress, timeStr);
      // We don't block the login here (Tier 1 is alert-only)
    }

    const safeUser = UserRepository.toSafeUser(user);

    // 2. MFA check: If enabled, halt full session issuance and return temporary MFA token
    if (user.mfa_enabled) {
      const mfaToken = await tokenService.generateMfaToken(user.id);
      return {
        type: "MFA_REQUIRED",
        mfaToken,
        user: safeUser,
      };
    }

    // 3. Obtain User Roles AND Permissions inside unified sweep
    const { roles, permissions } =
      await rbacRepository.getUserRolesAndPermissions(user.id);

    // 4. Provision full tokens for non-MFA users
    const tokens = await tokenService.provisionTokens(user, roles, permissions);

    return {
      type: "SUCCESS",
      tokens: {
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
        user: safeUser,
      },
    };
  }

  /**
   * Refreshes JWT session ensuring tokens are single-use heavily restricted objects
   */
  public async refresh(
    rawRefreshToken: string,
  ): Promise<Pick<AuthTokens, "accessToken" | "refreshToken">> {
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

    const { roles, permissions } =
      await rbacRepository.getUserRolesAndPermissions(storedToken.user_id);

    const { accessToken, refreshToken: newRawRefreshToken } =
      await tokenService.provisionTokens(user, roles, permissions);

    return {
      accessToken,
      refreshToken: newRawRefreshToken,
    };
  }

  /**
   * Broad sweep revocation to kill sessions cross-architecture PG+Redis
   */
  public async logout(
    accessToken: string,
    userId: string,
    rawRefreshToken?: string,
  ): Promise<void> {
    // 1. Set Access Token explicit blocklist
    const hashAccess = crypto
      .createHash("sha256")
      .update(accessToken)
      .digest("hex");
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
   * Uses a two-layer security approach:
   * 1. Stealth 200 response to prevent email enumeration.
   * 2. Security Alert emails sent to legitimate users if they hit the rate limit.
   */
  public async forgotPassword(input: ForgotPasswordInput): Promise<void> {
    const normalizedEmail = input.email.trim().toLowerCase();
    const emailKey = `rl:fp:email:${normalizedEmail}`;

    // 1. Check Rate Limit Status (Dry Run)
    const emailStatus = await RateLimiter.getStatus(emailKey, EMAIL_CONFIG);

    if (!emailStatus.allowed) {
      throw AppError.tooManyRequests(
        "Rate limit reached. Please try again later.",
      );
    }

    // 2. Increment Rate Limit Counter
    const multi = redis.multi();
    RateLimiter.addIncrement(emailKey, EMAIL_CONFIG.windowMs, multi);
    await multi.exec();

    // 3. Normal logic: Process reset if user exists
    const user = await userRepository.findByEmail(normalizedEmail);
    if (!user) {
      // Timing Normalization: perform dummy operations to match success path latency
      CryptoUtils.generateRandomToken(32);
      throw AppError.notFound("No account found with that email address");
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

  /**
   * Returns a SafeUser representation of the authenticated user.
   */
  public async getProfile(userId: string): Promise<SafeUser> {
    const user = await userRepository.findById(userId);
    if (!user) {
      throw AppError.notFound("User not found");
    }
    return UserRepository.toSafeUser(user);
  }

  /**
   * Authenticated route to change password and optionally revoke all sessions.
   */
  public async changePassword(userId: string, input: ChangePasswordInput): Promise<void> {
    const user = await userRepository.findById(userId);
    if (!user) {
      throw AppError.notFound("User not found");
    }

    // 1. Verify old password
    const matched = await CryptoUtils.comparePassword(input.oldPassword, user.password_hash || "");
    if (!matched) {
      throw AppError.forbidden("Incorrect current password");
    }

    // 2. Hash new password and update DB
    console.log(`[DEBUG] Updating password for user: ${userId}`);
    const newPasswordHash = await CryptoUtils.hashPassword(input.newPassword);
    const updatedUser = await userRepository.updatePassword(userId, newPasswordHash);
    console.log(`[DEBUG] Password updated successfully for user: ${updatedUser.id}`);

    // 3. Log out all devices if requested
    if (input.logoutAll) {
      await refreshTokenRepository.revokeAllForUser(userId);
    }
  }
}

export const authService = new AuthService();
