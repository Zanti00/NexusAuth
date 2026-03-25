// @ts-expect-error - otplib type definitions mismatch under nodenext
import { authenticator } from "otplib";
import qrcode from "qrcode";
import { userRepository } from "../repositories/user.repository.js";
import { CryptoUtils } from "../utils/crypto.js";
import { AppError } from "../utils/errors.js";
import crypto from "node:crypto";

// Configure otplib strictly mapped per constraints
authenticator.options = { window: 1 };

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
  public async enroll(userId: string, email: string) {
    const user = await userRepository.findById(userId);
    if (!user) throw AppError.unauthorized("User not found");
    if (user.mfa_enabled) {
      throw AppError.conflict("MFA is already enabled");
    }

    const secret = authenticator.generateSecret();
    const otpauth = authenticator.keyuri(email, "NexusAuth", secret);
    
    // Provide 10 securely random backup codes
    const backupCodes = Array.from({ length: 10 }).map(() =>
      crypto.randomBytes(4).toString("hex")
    );

    const metadata: MfaMetadata = { secret, backupCodes };

    // Encrypt at rest via GCM exactly mapping string bytes dynamically
    const encryptedData = CryptoUtils.encryptMfaData(JSON.stringify(metadata));

    await userRepository.updateMfa(userId, false, encryptedData);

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
  public async verify(userId: string, token: string): Promise<boolean> {
    const user = await userRepository.findById(userId);
    if (!user || !user.mfa_secret) {
      throw AppError.unauthorized("MFA setup is not found or valid.");
    }

    const decryptedStr = CryptoUtils.decryptMfaData(user.mfa_secret);
    const metadata: MfaMetadata = JSON.parse(decryptedStr);

    // Check TOTP with +/-1 window tolerance built-in via Otplib
    let isValidTemplate = authenticator.verify({
      token,
      secret: metadata.secret,
    });

    // Check Backup Rules if standard fails
    if (!isValidTemplate) {
      const backupIndex = metadata.backupCodes.findIndex((b) => b === token);
      if (backupIndex !== -1) {
        isValidTemplate = true;
        // Strip out the used backup directly and write back into persistence safely updating record exactly
        metadata.backupCodes.splice(backupIndex, 1);
        const newlyEncrypted = CryptoUtils.encryptMfaData(
          JSON.stringify(metadata)
        );
        // Persist true active usage explicitly mapping the used code removal cleanly
        await userRepository.updateMfa(userId, true, newlyEncrypted);
        return true;
      }
    }

    if (!isValidTemplate) {
      throw AppError.unauthorized("Invalid MFA code");
    }

    // Standard enablement logic firing cleanly validating initial setups inherently
    if (!user.mfa_enabled) {
      await userRepository.updateMfa(userId, true, user.mfa_secret);
    }

    return true;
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
}

export const mfaService = new MfaService();
