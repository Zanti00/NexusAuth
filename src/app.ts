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
import swagger from "@fastify/swagger";
import swaggerUi from "@fastify/swagger-ui";
import { jsonSchemaTransform, serializerCompiler, validatorCompiler } from "fastify-type-provider-zod";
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

  // Zod Type Provider Setup
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);

  // Swagger Documentation
  app.register(swagger, {
    openapi: {
      info: {
        title: "NexusAuth API",
        description: "API documentation for NexusAuth Authentication Service",
        version: "1.0.0",
      },
      components: {
        securitySchemes: {
          bearerAuth: {
            type: "http",
            scheme: "bearer",
            bearerFormat: "JWT",
          },
        },
      },
    },
    transform: jsonSchemaTransform,
  });

  app.register(swaggerUi, {
    routePrefix: "/docs",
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
