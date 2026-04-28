import Fastify from "fastify";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import { registerGoogleOAuth } from "./config/google-oauth.js";
import { config } from "./config/index.js";
import { authRoutes } from "./routes/auth.routes.js";
import { mfaRoutes } from "./routes/mfa.routes.js";
import { rbacRoutes } from "./routes/rbac.routes.js";
import { errorHandler } from "./middleware/error.middleware.js";

export async function buildApp() {
  const app = Fastify({
    logger: {
      level: config.NODE_ENV === "production" ? "info" : "debug",
      transport:
        config.NODE_ENV !== "production"
          ? { target: "pino-pretty" }
          : undefined,
    },
  });

  // Error handling
  app.setErrorHandler(errorHandler);

  // Canonical Host Enforcement (Step 1 of plan)
  // Ensures cookies are only set/read on 127.0.0.1 to avoid session fragmentation
  app.addHook("onRequest", async (req, reply) => {
    if (config.NODE_ENV === "test") return;
    const host = req.headers.host || "";
    if (host.includes("localhost")) {
      const newHost = host.replace("localhost", "127.0.0.1");
      const protocol = req.protocol || "http";
      const newUrl = `${protocol}://${newHost}${req.url}`;
      req.log.debug(
        { originalHost: host, targetUrl: newUrl },
        "Redirecting localhost to 127.0.0.1 for session consistency",
      );
      return reply.redirect(newUrl, 307);
    }
  });

  // Plugins
  app.register(helmet);
  app.register(cors, { origin: true, credentials: true });
  app.register(cookie);
  await registerGoogleOAuth(app);

  // Routes
  app.register(authRoutes, { prefix: "/auth" });
  app.register(mfaRoutes, { prefix: "/auth/mfa" });
  app.register(rbacRoutes, { prefix: "/auth/rbac" });

  // Health check
  app.get("/health", async () => ({ status: "ok" }));

  return app;
}
