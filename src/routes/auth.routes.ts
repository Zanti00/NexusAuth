import { FastifyInstance } from "fastify";
import { authController } from "../controllers/auth.controller.js";
import { googleAuthController } from "../controllers/google-auth.controller.js";
import { authMiddleware } from "../middleware/auth.middleware.js";
import { loginRateLimiter } from "../middleware/login-limiter.middleware.js";
import { forgotPasswordLimiter } from "../middleware/forgot-password-limiter.middleware.js";
import {
  RegisterSchema,
  LoginSchema,
  ForgotPasswordSchema,
  ResetPasswordSchema,
  ChangePasswordSchema,
} from "../schemas/auth.schema.js";

export async function authRoutes(app: FastifyInstance) {
  // Public Identity / Token operations
  app.post(
    "/register",
    { schema: { body: RegisterSchema } },
    authController.register.bind(authController)
  );

  app.get("/verify", authController.verify.bind(authController));
  
  app.post(
    "/login",
    {
      preHandler: loginRateLimiter,
      schema: { body: LoginSchema },
    },
    authController.login.bind(authController)
  );

  app.post(
    "/forgot-password",
    {
      preHandler: forgotPasswordLimiter,
      schema: { body: ForgotPasswordSchema },
    },
    authController.forgotPassword.bind(authController)
  );
  app.post(
    "/reset-password",
    { schema: { body: ResetPasswordSchema } },
    authController.resetPassword.bind(authController)
  );
  
  app.post("/refresh", authController.refresh.bind(authController));
  app.get("/.well-known/jwks.json", authController.jwks.bind(authController));

  // Google OAuth callback (Step 8 registration)
  app.get("/google/callback", googleAuthController.googleCallbackController.bind(googleAuthController));

  // Protected Identity / Token operations
  app.register(async (protectedRoutes) => {
    protectedRoutes.addHook("onRequest", authMiddleware);

    // Fetch the current authenticated user's profile
    protectedRoutes.get("/me", authController.me.bind(authController));

    // Authenticated password change
    protectedRoutes.post(
      "/change-password",
      { schema: { body: ChangePasswordSchema } },
      authController.changePassword.bind(authController)
    );

    // Logout leverages Redis Access-Token blocklisting explicitly checking req.user bindings
    protectedRoutes.post("/logout", authController.logout.bind(authController));
  });
}
