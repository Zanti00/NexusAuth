import { FastifyRequest, FastifyReply } from "fastify";
import { mfaService } from "../services/mfa.service.js";
import { AppError } from "../utils/errors.js";
import { z } from "zod";
import { rbacRepository } from "../repositories/rbac.repository.js";
import { userRepository } from "../repositories/user.repository.js";
import { tokenService } from "../services/token.service.js";
import { config } from "../config/index.js";

const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: config.NODE_ENV === "production",
  sameSite: "strict" as const,
  path: "/",
};

// Body schema definitions targeting clean integer/string conversions implicitly handling standard validation
const VerifyMfaSchema = z.object({
  token: z.string().min(6).max(10), // Allow 6 digit TOTP or long Backup Hex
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
   * Endpoint activating the user's setup if disabled, or dynamically acting as a standard 2FA gateway.
   */
  public async verify(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) throw AppError.unauthorized("Authentication required");
    const input = VerifyMfaSchema.parse(req.body);

    const { backupCodes } = await mfaService.verify(
      req.user.userId,
      input.token,
    );

    // 2. Provision new fully authenticated tokens
    const user = await userRepository.findById(req.user.userId);
    if (!user) throw AppError.unauthorized("User not found");

    const { roles, permissions } =
      await rbacRepository.getUserRolesAndPermissions(user.id);
    const authTokens = await tokenService.provisionTokens(
      user,
      roles,
      permissions,
      true,
    );

    // 3. Set standard HttpOnly cookies with new rotating tokens
    reply.setCookie("refresh_token", authTokens.refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: config.JWT_REFRESH_TOKEN_TTL,
    });

    reply.setCookie("access_token", authTokens.accessToken, {
      ...COOKIE_OPTIONS,
      maxAge: config.JWT_ACCESS_TOKEN_TTL,
    });

    return reply.status(200).send({
      success: true,
      data: {
        accessToken: authTokens.accessToken,
        backupCodes,
      },
    });
  }

  /**
   * Disables MFA safely enforcing a valid token operation confirming ownership.
   */
  public async disable(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) throw AppError.unauthorized("Authentication required");
    const input = VerifyMfaSchema.parse(req.body);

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
