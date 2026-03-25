import { rbacRepository } from "../repositories/rbac.repository.js";

// Provide business validations inside the logic
export class RbacService {
  /**
   * Evaluates logic, then executes natively the requested permissions map.
   */
  public async assignRole(userId: string, roleName: string) {
    // In real applications verify existence, for brevity we push straight to constraint table rules
    await rbacRepository.assignRoleToUser(userId, roleName);
    return true;
  }

  public async removeRole(userId: string, roleName: string) {
    await rbacRepository.unassignRoleFromUser(userId, roleName);
    return true;
  }

  public async assignPermission(roleName: string, permissionName: string) {
    await rbacRepository.assignPermissionToRole(roleName, permissionName);
    return true;
  }
}

export const rbacService = new RbacService();
