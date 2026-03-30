import { FastifyRequest, FastifyReply } from "fastify";
import {
  authService,
  RegisterSchema,
  LoginSchema,
} from "../services/auth.service.js";
import { config } from "../config/index.js";
import { AppError } from "../utils/errors.js";
import { tokenUtils } from "../utils/token.js";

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
    const user = await authService.register(input);

    return reply.status(201).send({
      success: true,
      data: { user },
    });
  }

  public async verify(req: FastifyRequest, reply: FastifyReply) {
    const { token } = req.query as { token: string };

    const LoginUrl = "http://localhost:3000/login?verified=true";

    if (!token) {
      throw AppError.badRequest("Missing verification token");
    }

    try {
      const payload = await tokenUtils.verifyVerificationToken(token);

      await authService.verifyUser(payload.userId);

      return reply.redirect(LoginUrl);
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

    const authTokens = await authService.login(input, ipAddress);

    // The Refresh Token is securely stored inside this HttpOnly browser cache
    // The Access Token defaults directly to payload body or also cookie based on preference, here relying on user prompt (refresh token explicitly needs httponly cookie)
    reply.setCookie("refresh_token", authTokens.refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: config.JWT_REFRESH_TOKEN_TTL, // TTL matching env defined cookie rules
    });

    return reply.status(200).send({
      success: true,
      data: {
        accessToken: authTokens.accessToken,
        user: authTokens.user,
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

    // 3. Issue the new single-use Refresh Token via secure Cookie pipeline
    reply.setCookie("refresh_token", authTokens.refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: config.JWT_REFRESH_TOKEN_TTL,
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
    const accessToken = authHeader?.split(" ")[1];

    if (!accessToken || !req.user) {
      throw AppError.unauthorized("Authentication required for logout");
    }

    // Completely invalidate the payload combinations asynchronously into redis blocklist + DB revokes
    await authService.logout(accessToken, req.user.userId, rawRefreshToken);

    // Actively clear cookie
    reply.clearCookie("refresh_token", COOKIE_OPTIONS);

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
}

export const authController = new AuthController();
