import { FastifyRequest, FastifyReply } from "fastify";
import { authService } from "../services/auth.service.js";
import {
  RegisterSchema,
  LoginSchema,
  ForgotPasswordSchema,
  ResetPasswordSchema,
} from "../schemas/auth.schema.js";
import { config } from "../config/index.js";
import { AppError } from "../utils/errors.js";
import { tokenUtils } from "../utils/token.js";
import crypto from "node:crypto";

// Options configured for securely appending rotation and standard auth cookies
const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: config.NODE_ENV === "production",
  sameSite: "strict" as const,
  path: "/",
};

export class AuthController {
  /**
   * Handles user creation and securely responds with stripped objects.
   */
  public async register(req: FastifyRequest, reply: FastifyReply) {
    const input = RegisterSchema.parse(req.body);
    
    try {
      const user = await authService.register(input, req.ip);

      return reply.status(201).send({
        success: true,
        data: { user },
      });
    } catch (error) {
      // Clean Stealth: If registration fails due to duplicate email/username, return fake success
      if (error instanceof AppError && error.statusCode === 409) {
        req.log.info(`[STEALTH AUDIT] Registration conflict for ${input.email} / ${input.username}: ${error.message}`);
        
        if (config.NODE_ENV === "development") {
          reply.header("X-Debug-Original-Status", "409");
          reply.header("X-Debug-Original-Message", error.message);
        }

        return reply.status(201).send({
          success: true,
          data: {
            user: {
              id: crypto.randomUUID(),
              email: input.email,
              username: input.username,
              google_id: null,
              mfa_enabled: false,
              is_verified: false,
              created_at: new Date(),
              updated_at: new Date(),
            },
          },
        });
      }
      throw error;
    }
  }

  public async verify(req: FastifyRequest, reply: FastifyReply) {
    const { token } = req.query as { token: string };

    const loginUrl = `${config.FRONTEND_URL}/login`;

    if (!token) {
      throw AppError.badRequest("Missing verification token");
    }

    try {
      const payload = await tokenUtils.verifyVerificationToken(token);

      await authService.verifyUser(payload.userId);

      // Set a short-lived flash cookie so the frontend can show the "Verified" toast
      // httpOnly is false so the client-side JavaScript can read and delete it
      reply.setCookie("verified_toast", "true", {
        path: "/",
        maxAge: 30, // Expires in 30 seconds (plenty for a redirect)
        httpOnly: false,
        secure: config.NODE_ENV === "production",
      });

      return reply.redirect(loginUrl);
    } catch (error) {
      throw AppError.unauthorized("Link is invalid or has expired.");
    }
  }

  /**
   * Orchestrates the strict login pipeline + Cookie placement
   */
  public async login(req: FastifyRequest, reply: FastifyReply) {
    const input = LoginSchema.parse(req.body);
    const ipAddress = req.ip;

    const result = await authService.login(input, ipAddress);

    if (result.type === "MFA_REQUIRED") {
      return reply.status(200).send({
        success: true,
        data: {
          mfaRequired: true,
          mfaToken: result.mfaToken,
          user: result.user,
        },
      });
    }

    const { tokens } = result;
    // 1. Set standard HttpOnly Refresh Token cookie for secure rotation
    reply.setCookie("refresh_token", tokens.refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: config.JWT_REFRESH_TOKEN_TTL,
    });

    // 2. Set HttpOnly Access Token cookie for immediate browser-based auth/SSO
    reply.setCookie("access_token", tokens.accessToken, {
      ...COOKIE_OPTIONS,
      maxAge: config.JWT_ACCESS_TOKEN_TTL,
    });

    return reply.status(200).send({
      success: true,
      data: {
        accessToken: tokens.accessToken,
        user: tokens.user,
      },
    });
  }
  public async refresh(req: FastifyRequest, reply: FastifyReply) {
    // 1. Extract raw refresh token purely from securely flagged HTTP-only cookie
    const rawRefreshToken = req.cookies.refresh_token;

    if (!rawRefreshToken) {
      throw AppError.unauthorized("Missing refresh token");
    }

    // 2. Refresh cycle: Service strictly generates identically constrained single-use elements
    const authTokens = await authService.refresh(rawRefreshToken);

    // 3. Update both secure Cookie pipelines with new rotating tokens
    reply.setCookie("refresh_token", authTokens.refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: config.JWT_REFRESH_TOKEN_TTL,
    });

    reply.setCookie("access_token", authTokens.accessToken, {
      ...COOKIE_OPTIONS,
      maxAge: config.JWT_ACCESS_TOKEN_TTL,
    });

    // 4. Return new rotating Access Token over API
    return reply.status(200).send({
      success: true,
      data: {
        accessToken: authTokens.accessToken,
      },
    });
  }

  /**
   * Cleans sessions securely terminating Refresh Cookie and caching blacklisted Access token.
   */
  public async logout(req: FastifyRequest, reply: FastifyReply) {
    const rawRefreshToken = req.cookies.refresh_token;
    const authHeader = req.headers.authorization;
    const accessToken = authHeader?.split(" ")[1] || req.cookies.access_token;

    if (!accessToken || !req.user) {
      throw AppError.unauthorized("Authentication required for logout");
    }

    // Completely invalidate the payload combinations asynchronously into redis blocklist + DB revokes
    await authService.logout(accessToken, req.user.userId, rawRefreshToken);

    // Actively clear cookies
    reply.clearCookie("refresh_token", COOKIE_OPTIONS);
    reply.clearCookie("access_token", COOKIE_OPTIONS);

    return reply.status(200).send({
      success: true,
      message: "Successfully logged out",
    });
  }

  /**
   * Public Web Keys representing the exact key material used to sign active JWTS mathematically.
   */
  public async jwks(req: FastifyRequest, reply: FastifyReply) {
    const { JwtUtils } = await import("../utils/jwt.js");
    const jwks = await JwtUtils.getJWKS();

    return reply.status(200).send(jwks);
  }

  /**
   * Triggers the forgot password flow.
   */
  public async forgotPassword(req: FastifyRequest, reply: FastifyReply) {
    const input = ForgotPasswordSchema.parse(req.body);
    const GENERIC_MSG = "If that address is registered, a reset link has been sent.";

    try {
      await authService.forgotPassword(input);
    } catch (error) {
      // Clean Stealth: If email is not found, return fake success to prevent enumeration
      if (error instanceof AppError && error.statusCode === 404) {
        req.log.info(`[STEALTH AUDIT] Forgot password attempt for non-existent email: ${input.email}`);
        
        if (config.NODE_ENV === "development") {
          reply.header("X-Debug-Original-Status", "404");
          reply.header("X-Debug-Original-Message", error.message);
        }

        return reply.status(200).send({
          success: true,
          message: GENERIC_MSG,
        });
      }
      throw error;
    }

    return reply.status(200).send({
      success: true,
      message: GENERIC_MSG,
    });
  }

  /**
   * Resets the user's password using a valid token.
   */
  public async resetPassword(req: FastifyRequest, reply: FastifyReply) {
    const input = ResetPasswordSchema.parse(req.body);
    await authService.resetPassword(input);

    return reply.status(200).send({
      success: true,
      message: "Password successfully updated",
    });
  }

  /**
   * Authenticated endpoint to change password.
   */
  public async changePassword(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) {
      throw AppError.unauthorized("Authentication required");
    }

    const { ChangePasswordSchema } = await import("../schemas/auth.schema.js");
    const input = ChangePasswordSchema.parse(req.body);

    await authService.changePassword(req.user.userId, input);

    if (input.logoutAll) {
      reply.clearCookie("access_token", COOKIE_OPTIONS);
      reply.clearCookie("refresh_token", COOKIE_OPTIONS);
    }

    return reply.status(200).send({
      success: true,
      message: "Password successfully updated",
      data: { loggedOut: input.logoutAll }
    });
  }

  /**
   * Fetches the profile of the currently authenticated user.
   */
  public async me(req: FastifyRequest, reply: FastifyReply) {
    if (!req.user) {
      throw AppError.unauthorized("Authentication required");
    }

    const user = await authService.getProfile(req.user.userId);

    return reply.status(200).send({
      success: true,
      data: { user },
    });
  }
}

export const authController = new AuthController();
