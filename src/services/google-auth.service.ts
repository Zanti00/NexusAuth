import { userRepository } from "../repositories/user.repository.js";
import { rbacRepository } from "../repositories/rbac.repository.js";
import { tokenService, TokenProvision } from "./token.service.js";
import { SafeUser } from "../repositories/user.repository.js";

export interface GoogleProfile {
  id: string;
  email: string;
  verified_email: boolean;
  name: string;
  given_name: string;
  family_name: string;
  picture: string;
  locale: string;
}

export interface GoogleAuthResult extends TokenProvision {
  user: SafeUser;
}

export class GoogleAuthService {
  /**
   * Processes the Google OAuth profile:
   * 1. Upserts the user (linking by email if necessary).
   * 2. Fetches RBAC data.
   * 3. Provisions JWT & Refresh tokens.
   */
  public async handleGoogleCallback(profile: GoogleProfile): Promise<GoogleAuthResult> {
    // 1. Upsert lookup logic
    // is_verified is set to true as Google emails are verified.
    const user = await userRepository.upsertGoogleUser({
      email: profile.email,
      google_id: profile.id,
      is_verified: true,
    });

    // 2. Obtain RBAC context
    const { roles, permissions } = await rbacRepository.getUserRolesAndPermissions(user.id);

    // 3. Provision tokens (converged logic)
    // MFA is considered bypassed for OAuth flow unless specifically required later.
    const tokens = await tokenService.provisionTokens(user, roles, permissions, true);

    const safeUser = userRepository.constructor.prototype.constructor.toSafeUser(user);

    return {
       ...tokens,
       user: safeUser,
    };
  }
}

export const googleAuthService = new GoogleAuthService();
