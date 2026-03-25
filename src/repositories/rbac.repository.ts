import { PoolClient } from "pg";
import { BaseRepository } from "./base.repository.js";

export interface Role {
  id: string;
  name: string;
  description: string | null;
}

export interface Permission {
  id: string;
  name: string;
  resource: string;
  action: string;
}

export class RbacRepository extends BaseRepository {
  /**
   * Complex resolution pulling both stringified roles and all deduplicated 
   * stringified permissions attached dynamically to those roles for a given user.
   */
  public async getUserRolesAndPermissions(
    userId: string,
    client?: PoolClient
  ): Promise<{ roles: string[]; permissions: string[] }> {
    const rolesQuery = `
      SELECT r.name
      FROM roles r
      INNER JOIN user_roles ur ON ur.role_id = r.id
      WHERE ur.user_id = $1;
    `;
    const rolesResult = await this.query<{ name: string }>(rolesQuery, [userId], client);
    const roles = rolesResult.map((r) => r.name);

    if (roles.length === 0) {
      return { roles: [], permissions: [] };
    }

    const permsQuery = `
      SELECT DISTINCT p.name
      FROM permissions p
      INNER JOIN role_permissions rp ON rp.permission_id = p.id
      INNER JOIN user_roles ur ON ur.role_id = rp.role_id
      WHERE ur.user_id = $1;
    `;
    const permsResult = await this.query<{ name: string }>(permsQuery, [userId], client);
    const permissions = permsResult.map((p) => p.name);

    return { roles, permissions };
  }

  /**
   * Admin: Creates a novel role shape
   */
  public async createRole(name: string, description?: string, client?: PoolClient): Promise<Role> {
    const query = `
      INSERT INTO roles (name, description)
      VALUES ($1, $2)
      RETURNING id, name, description;
    `;
    const role = await this.queryOne<Role>(query, [name, description || null], client);
    if (!role) throw new Error("Failed to create role");
    return role;
  }

  /**
   * Admin: Connects a user stringively to an active role mapping Table relationships
   */
  public async assignRoleToUser(userId: string, roleName: string, client?: PoolClient): Promise<void> {
    const query = `
      INSERT INTO user_roles (user_id, role_id)
      SELECT $1, id FROM roles WHERE name = $2
      ON CONFLICT DO NOTHING;
    `;
    await this.query(query, [userId, roleName], client);
  }

  /**
   * Admin: Removes a user from an active role mapping
   */
  public async unassignRoleFromUser(userId: string, roleName: string, client?: PoolClient): Promise<void> {
    const query = `
      DELETE FROM user_roles
      WHERE user_id = $1 AND role_id = (SELECT id FROM roles WHERE name = $2);
    `;
    await this.query(query, [userId, roleName], client);
  }

  /**
   * Admin: Connects a system permission directly to a logical role 
   */
  public async assignPermissionToRole(roleName: string, permissionName: string, client?: PoolClient): Promise<void> {
    const query = `
      INSERT INTO role_permissions (role_id, permission_id)
      SELECT r.id, p.id
      FROM roles r, permissions p
      WHERE r.name = $1 AND p.name = $2
      ON CONFLICT DO NOTHING;
    `;
    await this.query(query, [roleName, permissionName], client);
  }
}

export const rbacRepository = new RbacRepository();
