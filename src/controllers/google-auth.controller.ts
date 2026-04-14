import { FastifyRequest, FastifyReply } from "fastify";
import {
  googleAuthService,
  GoogleProfile,
} from "../services/google-auth.service.js";
import { config } from "../config/index.js";
import { AppError } from "../utils/errors.js";

export class GoogleAuthController {
  /**
   * Handles the OAuth2 callback from Google.
   * Exchange code, fetch profile, upsert user, and issue tokens.
   */
  public async googleCallbackController(
    req: FastifyRequest,
    reply: FastifyReply,
  ) {
    // 0. Proactively check if Google returned an error (e.g. user cancelled)
    const { error: queryError } = req.query as { error?: string };
    if (queryError) {
      return reply.redirect(
        `${config.FRONTEND_URL}/auth/callback?error=${queryError}`,
      );
    }

    try {
      // 1. Exchange the authorization code for tokens using @fastify/oauth2
      // The plugin adds 'googleOAuth2' to the fastify instance
      const { token } = await (
        req.server as any
      ).googleOAuth2.getAccessTokenFromAuthorizationCodeFlow(req);

      if (!token || !token.access_token) {
        // Handle denial or failure
        return reply.redirect(
          `${config.FRONTEND_URL}/auth/callback?error=access_denied`,
        );
      }

      // 2. Fetch Gaussian-verified profile from Google UserInfo API
      const response = await fetch(
        "https://www.googleapis.com/oauth2/v2/userinfo",
        {
          headers: {
            Authorization: `Bearer ${token.access_token}`,
          },
        },
      );

      if (!response.ok) {
        throw AppError.internal("Failed to fetch Google profile");
      }

      const profile = (await response.json()) as GoogleProfile;

      // 3. Process the identity and provision session tokens
      const { accessToken, refreshToken, user } =
        await googleAuthService.handleGoogleCallback(profile);

      // 4. Set Refresh Token as an HttpOnly, Secure, SameSite=Strict cookie (Hard constraint Step 8)
      // Scoped specifically to /auth/refresh
      reply.setCookie("refresh_token", refreshToken, {
        httpOnly: true,
        secure: config.NODE_ENV === "production",
        sameSite: "strict",
        path: "/auth/refresh",
        maxAge: config.JWT_REFRESH_TOKEN_TTL,
      });

      // 5. Redirect to frontend with access token (Step 8 requirement)
      return reply.redirect(
        `${config.FRONTEND_URL}/auth/callback?token=${accessToken}`,
      );
    } catch (error) {
      req.log.error(error);
      // Redirect to frontend with generic error for better UX
      return reply.redirect(
        `${config.FRONTEND_URL}/auth/callback?error=authentication_failed`,
      );
    }
  }
}

export const googleAuthController = new GoogleAuthController();
