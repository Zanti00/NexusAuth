import { FastifyRequest, FastifyReply } from "fastify";
import { rbacService } from "../services/rbac.service.js";
import { z } from "zod";

const AssignRoleSchema = z.object({
  userId: z.string().uuid(),
  roleName: z.string()
});

const AssignPermSchema = z.object({
  roleName: z.string(),
  permissionName: z.string()
});

export class RbacController {
  
  public async assignRole(req: FastifyRequest, reply: FastifyReply) {
    const input = AssignRoleSchema.parse(req.body);
    await rbacService.assignRole(input.userId, input.roleName);

    return reply.status(200).send({
      success: true,
      message: `Role ${input.roleName} effectively granted to user ${input.userId}`,
    });
  }

  public async removeRole(req: FastifyRequest, reply: FastifyReply) {
    const input = AssignRoleSchema.parse(req.body);
    await rbacService.removeRole(input.userId, input.roleName);

    return reply.status(200).send({
      success: true,
      message: `Role ${input.roleName} completely withdrawn from user ${input.userId}`,
    });
  }

  public async assignPermission(req: FastifyRequest, reply: FastifyReply) {
    const input = AssignPermSchema.parse(req.body);
    await rbacService.assignPermission(input.roleName, input.permissionName);

    return reply.status(200).send({
      success: true,
      message: `Permission ${input.permissionName} seamlessly linked to role ${input.roleName}`,
    });
  }
}

export const rbacController = new RbacController();
