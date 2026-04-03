import { FastifyInstance } from "fastify";
import { mfaController } from "../controllers/mfa.controller.js";
import { authMiddleware } from "../middleware/auth.middleware.js";

export async function mfaRoutes(app: FastifyInstance) {
  // Enforce rigid token bindings explicitly over all MFA structural endpoints mapping natively to req.user contexts
  app.register(async (protectedRoutes) => {
    protectedRoutes.addHook("onRequest", authMiddleware);

    protectedRoutes.post("/enroll", mfaController.enroll.bind(mfaController));
    protectedRoutes.post("/verify", mfaController.verify.bind(mfaController));
    protectedRoutes.post("/disable", mfaController.disable.bind(mfaController));
    protectedRoutes.post("/codes/regenerate", mfaController.regenerateBackupCodes.bind(mfaController));
  });
}
