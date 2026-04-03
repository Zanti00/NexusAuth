import { generateSecret, generateURI, verify } from "otplib";
import qrcode from "qrcode";
import { userRepository } from "../repositories/user.repository.js";
import { CryptoUtils } from "../utils/crypto.js";
import { AppError } from "../utils/errors.js";
import nodeCrypto from "node:crypto";

// Use standard functional exports from otplib v13 for the best ESM compatibility
// These functions are async and take configuration objects

/**
 * Shape of the unencrypted JSON payload stored physically in the database.
 */
export interface MfaMetadata {
  secret: string;
  backupCodes: string[];
}

export class MfaService {
  /**
   * Generates a new secret mathematically and provides the QR scanning URL + Backup keys.
   */
  public async enroll(userId: string) {
    const user = await userRepository.findById(userId);
    if (!user) throw AppError.unauthorized("User not found");
    if (user.mfa_enabled) {
      throw AppError.conflict("MFA is already enabled");
    }

    let secret: string;
    let backupCodes: string[];

    // If an enrollment is already in progress, reuse the existing secret/backups
    if (user.mfa_secret) {
      const decryptedStr = CryptoUtils.decryptMfaData(user.mfa_secret);
      const metadata: MfaMetadata = JSON.parse(decryptedStr);
      secret = metadata.secret;
      backupCodes = metadata.backupCodes;
    } else {
      secret = generateSecret();
      // Provide 10 securely random backup codes
      backupCodes = Array.from({ length: 10 }).map(() =>
        nodeCrypto.randomBytes(4).toString("hex"),
      );

      const metadata: MfaMetadata = { secret, backupCodes };
      // Encrypt at rest via GCM exactly mapping string bytes dynamically
      const encryptedData = CryptoUtils.encryptMfaData(
        JSON.stringify(metadata),
      );
      await userRepository.updateMfa(userId, false, encryptedData);
    }

    const otpauth = generateURI({
      secret,
      label: user.email,
      issuer: "NexusAuth",
    });
    console.log(`[MFA DEBUG] Enrollment URI: ${otpauth}`);

    // Return the visual mapping URI and the 1x viewable codes natively
    const qrCodeUrl = await qrcode.toDataURL(otpauth);

    return {
      qrCodeUrl,
      backupCodes,
      secret, // Providing the raw setup key optionally fallback for manual entry
    };
  }

  /**
   * Evaluates the submitted token. Supports both standard TOTP validation AND checking against backups dynamically.
   * Tolerates a 1 step skew naturally.
   */
  public async verify(
    userId: string,
    token: string,
  ): Promise<{ backupCodes: string[] }> {
    const user = await userRepository.findById(userId);
    if (!user || !user.mfa_secret) {
      throw AppError.unauthorized("MFA setup is not found or valid.");
    }

    const decryptedStr = CryptoUtils.decryptMfaData(user.mfa_secret);
    const metadata: MfaMetadata = JSON.parse(decryptedStr);

    // Check TOTP validity using the standard verify() method
    // result is any to handle polymorphic return from otplib v13
    const result: any = await verify({
      token,
      secret: metadata.secret,
      epochTolerance: 1, // tolerance for +/- 30 seconds
    });
    const isValidTemplate =
      result === true ||
      (result && typeof result === "object" && result.valid === true);

    // Server-side logging for debug visibility
    console.log(`[MFA DEBUG] Server Time: ${new Date().toISOString()}`);
    console.log(
      `[MFA DEBUG] User: ${userId} | Token: ${token} | Library Result: ${JSON.stringify(result)} | Final Choice: ${isValidTemplate}`,
    );

    // Check Backup Rules if standard fails
    if (!isValidTemplate) {
      const backupIndex = metadata.backupCodes.findIndex((b) => b === token);
      if (backupIndex !== -1) {
        // Strip out the used backup directly and write back into persistence safely updating record exactly
        metadata.backupCodes.splice(backupIndex, 1);
        const newlyEncrypted = CryptoUtils.encryptMfaData(
          JSON.stringify(metadata),
        );
        // Persist true active usage explicitly mapping the used code removal cleanly
        await userRepository.updateMfa(userId, true, newlyEncrypted);
        return { backupCodes: metadata.backupCodes };
      }
    }

    if (!isValidTemplate) {
      throw AppError.unauthorized("Invalid MFA code");
    }

    // Standard enablement logic firing cleanly validating initial setups inherently
    if (!user.mfa_enabled) {
      await userRepository.updateMfa(userId, true, user.mfa_secret);
    }

    return { backupCodes: metadata.backupCodes };
  }

  /**
   * Turns off MFA structurally providing token verification upfront to secure physical de-escalation actions inherently restricting account loss.
   */
  public async disable(userId: string, token: string) {
    // Rely exclusively on internal verify method resolving correctly
    await this.verify(userId, token);

    // Wiping traces completely mapping the fallback into Nulls
    await userRepository.updateMfa(userId, false, null);
    return true;
  }

  /**
   * Generates a fresh set of backup codes, replacing old ones.
   */
  public async regenerateBackupCodes(userId: string): Promise<string[]> {
    const user = await userRepository.findById(userId);
    if (!user || !user.mfa_secret || !user.mfa_enabled) {
      throw AppError.badRequest("MFA must be enabled to regenerate codes");
    }

    const decryptedStr = CryptoUtils.decryptMfaData(user.mfa_secret);
    const metadata: MfaMetadata = JSON.parse(decryptedStr);

    // Generate 10 new codes
    const newBackupCodes = Array.from({ length: 10 }).map(() =>
      nodeCrypto.randomBytes(4).toString("hex"),
    );

    metadata.backupCodes = newBackupCodes;

    const newlyEncrypted = CryptoUtils.encryptMfaData(JSON.stringify(metadata));
    await userRepository.updateMfa(userId, true, newlyEncrypted);

    return newBackupCodes;
  }
}

export const mfaService = new MfaService();
