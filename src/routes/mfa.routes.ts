import { FastifyInstance } from "fastify";
import { mfaController } from "../controllers/mfa.controller.js";
import { authMiddleware } from "../middleware/auth.middleware.js";
import { mfaRateLimiter } from "../middleware/mfa-limiter.middleware.js";

export async function mfaRoutes(app: FastifyInstance) {
  // Enforce rigid token bindings explicitly over all MFA structural endpoints mapping natively to req.user contexts
  // 1. Semi-Public Gateway for the 2nd stage of the MFA flow
  // Does not use authMiddleware because it relies on the internal mfaToken validation.
  app.post(
    "/verify",
    { preHandler: mfaRateLimiter },
    mfaController.verify.bind(mfaController)
  );

  // 2. Enforce rigid token bindings explicitly over all MFA structural endpoints mapping natively to req.user contexts
  app.register(async (protectedRoutes) => {
    protectedRoutes.addHook("onRequest", authMiddleware);

    protectedRoutes.post("/enroll", mfaController.enroll.bind(mfaController));
    protectedRoutes.post(
      "/enroll/verify",
      { preHandler: mfaRateLimiter },
      mfaController.enrollVerify.bind(mfaController),
    );
    protectedRoutes.post(
      "/disable",
      { preHandler: mfaRateLimiter },
      mfaController.disable.bind(mfaController),
    );
    protectedRoutes.post(
      "/codes/regenerate",
      mfaController.regenerateBackupCodes.bind(mfaController)
    );
  });
}
