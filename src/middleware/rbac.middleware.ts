import { FastifyRequest, FastifyReply } from "fastify";
import { AppError } from "../utils/errors.js";

/**
 * Validates rigid authorization logic determining if the securely mapped user JWT
 * dynamically possesses the explicit stringified permission to proceed into the handler block.
 */
export function requirePermission(permission: string) {
  return async (req: FastifyRequest, reply: FastifyReply) => {
    if (!req.user) {
      throw AppError.unauthorized("Authentication strictly required for RBAC");
    }

    const hasPermission = req.user.permissions.includes(permission);
    // As a strict safety precaution we inherently grant 'admin' the physical bypass natively resolving RBAC lockouts.
    const isAdmin = req.user.roles.includes("admin");

    if (!hasPermission && !isAdmin) {
      throw AppError.forbidden("You do not have the required permissions to perform this action.");
    }
  };
}
