import { FastifyRequest, FastifyReply } from "fastify";
import { mfaService } from "../services/mfa.service.js";
import { AppError } from "../utils/errors.js";
import { z } from "zod";
import { rbacRepository } from "../repositories/rbac.repository.js";
import { tokenService } from "../services/token.service.js";
import { User, UserRepository } from "../repositories/user.repository.js";
import { config } from "../config/index.js";
import { JwtUtils } from "../utils/jwt.js";
import { redis } from "../db/redis.js";

const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: config.NODE_ENV === "production",
  sameSite: "strict" as const,
  path: "/",
};

// Body schema definitions targeting clean integer/string conversions implicitly handling standard validation
const VerifyMfaSchema = z.object({
  token: z.string().min(6).max(10),
  mfaToken: z.string().min(1),
});

const EnrollMfaSchema = z.object({
  token: z.string().min(6).max(10),
});

export class MfaController {
  /**
   * Instructs the generation of new MFA records linking safely to QR data maps.
   */
  public async enroll(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) throw AppError.unauthorized("Authentication required");

    // The user identity is securely pulled from stateless JWT mapped payload
    const { userId } = req.user;

    const result = await mfaService.enroll(userId);

    return reply.status(200).send({
      success: true,
      data: result,
    });
  }

  /**
   * Completes the enrollment process while already authenticated.
   */
  public async enrollVerify(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) throw AppError.unauthorized("Authentication required");
    const input = EnrollMfaSchema.parse(req.body);

    const { user, backupCodes } = await mfaService.verify(
      req.user.userId,
      input.token,
    );

    return reply.status(200).send({
      success: true,
      message: "MFA enabled successfully",
      data: {
        user: UserRepository.toSafeUser(user),
        backupCodes,
      },
    });
  }

  /**
   * Endpoint activating the user's setup if disabled, or dynamically acting as a standard 2FA gateway.
   */
  public async verify(req: FastifyRequest, reply: FastifyReply) {
    const input = VerifyMfaSchema.parse(req.body);

    // 1. Validate the MFA Temporary Token
    const payload = await JwtUtils.verifyMfaToken(input.mfaToken);

    // 2. Replay Protection: Ensure JTI has not been used yet
    const jtiKey = `mfa:jti:${payload.jti}`;
    const alreadyUsed = await redis.get(jtiKey);
    if (alreadyUsed) {
      throw AppError.unauthorized("MFA session has expired or been reused. Please log in again.");
    }

    try {
      const { user, backupCodes } = await mfaService.verify(
        payload.userId,
        input.token,
      );

      // 3. Mark JTI as consumed to prevent replay attacks
      await redis.set(jtiKey, "1", "EX", 300); // 5 minute lockout for this specific token

      // 4. Provision new fully authenticated tokens
      const { roles, permissions } =
        await rbacRepository.getUserRolesAndPermissions(user.id);
      const authTokens = await tokenService.provisionTokens(
        user,
        roles,
        permissions,
      );

      // 5. Set standard HttpOnly cookies with new rotating tokens
      reply.setCookie("refresh_token", authTokens.refreshToken, {
        ...COOKIE_OPTIONS,
        maxAge: config.JWT_REFRESH_TOKEN_TTL,
      });

      reply.setCookie("access_token", authTokens.accessToken, {
        ...COOKIE_OPTIONS,
        maxAge: config.JWT_ACCESS_TOKEN_TTL,
      });

      console.log(`[MFA AUDIT] Success: user ${user.id} logged in via MFA`);

      return reply.status(200).send({
        success: true,
        data: {
          accessToken: authTokens.accessToken,
          user: UserRepository.toSafeUser(user), // Convert to safe representation
          backupCodes,
        },
      });
    } catch (error: any) {
      console.error(`[MFA ERROR] Verification failed: ${error.message}`, {
        userId: payload.userId,
        error: error,
      });
      console.log(`[MFA AUDIT] Failure: user ${payload.userId} attempted MFA with invalid code`);
      throw error;
    }
  }

  /**
   * Disables MFA safely enforcing a valid token operation confirming ownership.
   */
  public async disable(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) throw AppError.unauthorized("Authentication required");
    const input = EnrollMfaSchema.parse(req.body);

    await mfaService.disable(req.user.userId, input.token);

    return reply.status(200).send({
      success: true,
      message: "MFA disabled securely",
    });
  }

  /**
   * Replaces current backup codes with a new set.
   */
  public async regenerateBackupCodes(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) throw AppError.unauthorized("Authentication required");

    const backupCodes = await mfaService.regenerateBackupCodes(req.user.userId);

    return reply.status(200).send({
      success: true,
      data: { backupCodes },
    });
  }
}

export const mfaController = new MfaController();
