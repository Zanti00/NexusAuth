import { FastifyInstance } from "fastify";
import { authMiddleware } from "../middleware/auth.middleware.js";
import { requirePermission } from "../middleware/rbac.middleware.js";
import { rbacController } from "../controllers/rbac.controller.js";

export async function rbacRoutes(app: FastifyInstance) {
  // All RBAC endpoints strictly demand standard JWT verification globally across the encapsulated scope
  app.register(async (adminRoutes) => {
    adminRoutes.addHook("onRequest", authMiddleware);
    // Demands 'rbac:admin' string explicitly attached implicitly evaluating our new logic or inherently bypasses when holding 'admin'
    adminRoutes.addHook("onRequest", requirePermission("rbac:admin"));

    adminRoutes.post("/roles/assign", rbacController.assignRole.bind(rbacController));
    adminRoutes.post("/roles/remove", rbacController.removeRole.bind(rbacController));
    adminRoutes.post("/permissions/assign", rbacController.assignPermission.bind(rbacController));
  });
}
