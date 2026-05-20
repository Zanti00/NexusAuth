import { FastifyInstance } from "fastify";
import oauth2 from "@fastify/oauth2";
import { config } from "./index.js";

/**
 * Registers the Google OAuth2 plugin with @fastify/oauth2.
 * Configured as per Step 7 requirements.
 */
export async function registerGoogleOAuth(app: FastifyInstance) {
  await app.register(oauth2, {
    name: "googleOAuth2",
    scope: ["profile", "email"],
    credentials: {
      client: {
        id: config.GOOGLE_CLIENT_ID,
        secret: config.GOOGLE_CLIENT_SECRET,
      },
      auth: (oauth2 as any).GOOGLE_CONFIGURATION,
    },
    // The redirect URL that the user is sent to after authorizing (Step 7 callback URI from env)
    callbackUri: config.GOOGLE_CALLBACK_URL,
    // The internal route that triggers the redirect to Google (Step 7 requirement)
    startRedirectPath: "/auth/google",
  });
}
