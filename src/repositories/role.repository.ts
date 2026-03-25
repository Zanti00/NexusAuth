import { PoolClient } from "pg";
import { BaseRepository } from "./base.repository.js";

export class RoleRepository extends BaseRepository {
  /**
   * Retrieves string-array list of roles assigned to the given user ID.
   */
  public async getRolesForUser(
    userId: string,
    client?: PoolClient
  ): Promise<string[]> {
    const query = `
      SELECT r.name
      FROM roles r
      INNER JOIN user_roles ur ON ur.role_id = r.id
      WHERE ur.user_id = $1;
    `;
    const rows = await this.query<{ name: string }>(query, [userId], client);
    return rows.map((r) => r.name);
  }
}

export const roleRepository = new RoleRepository();
