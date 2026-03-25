import { FastifyRequest, FastifyReply } from "fastify";
import { mfaService } from "../services/mfa.service.js";
import { AppError } from "../utils/errors.js";
import { z } from "zod";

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
    
    // NOTE: Ideally email comes from the verified token or fetched profile, here we assume it's implicitly part of the context or we get it via a quick lookup if necessary. 
    // To simplify and decouple DB lookups in middleware, we retrieve it manually or just use "NexusUser" as the placeholder.
    // The service fetches the user internally and asserts logic. Passing "NexusUser" acts as the generic label for Otplib generated QRs.
    const result = await mfaService.enroll(userId, "NexusUser");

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

    const verified = await mfaService.verify(req.user.userId, input.token);

    return reply.status(200).send({
      success: verified,
      message: "MFA code verified successfully"
    });
  }

  /**
   * Disables MFA safely enforcing a valid token operation confirming ownership.
   */
  public async disable(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) throw AppError.unauthorized("Authentication required");
    const input = VerifyMfaSchema.parse(req.body);

    const disabled = await mfaService.disable(req.user.userId, input.token);

    return reply.status(200).send({
      success: disabled,
      message: "MFA disabled securely"
    });
  }
}

export const mfaController = new MfaController();
