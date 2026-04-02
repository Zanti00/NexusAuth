import crypto from "node:crypto";
import bcrypt from "bcrypt";

// Bcrypt rounds strictly set to 12 as per instructions (>= 12)
const BCRYPT_ROUNDS = 12;

export const CryptoUtils = {
  /**
   * Hashes a plain text password using bcrypt and 12 rounds.
   */
  async hashPassword(password: string): Promise<string> {
    return bcrypt.hash(password, BCRYPT_ROUNDS);
  },

  /**
   * Verifies if a plain text password matches its hash safely.
   */
  async comparePassword(password: string, hash: string): Promise<boolean> {
    return bcrypt.compare(password, hash);
  },

  /**
   * Generates a securely random refresh token string.
   */
  generateRefreshToken(): string {
    return crypto.randomBytes(40).toString("hex");
  },

  /**
   * Hashes the generated refresh token before storing it into the database.
   * SHA-256 is sufficient as the token itself has high entropy.
   */
  hashRefreshToken(token: string): string {
    return crypto.createHash("sha256").update(token).digest("hex");
  },

  /**
   * Generates a cryptographically secure random token in hex format.
   */
  generateRandomToken(bytes: number = 32): string {
    return crypto.randomBytes(bytes).toString("hex");
  },

  /**
   * Generic SHA-256 hasher for tokens (Reset Password, etc.)
   */
  hashToken(token: string): string {
    return crypto.createHash("sha256").update(token).digest("hex");
  },

  /**
   * AES-256-GCM Encryption standard to safeguard TOTP secrets natively at rest over PG.
   */
  encryptMfaData(data: string): string {
    // 12 bytes is standard for GCM operations natively
    const iv = crypto.randomBytes(12);
    // Assumes MFA_ENCRYPTION_KEY is dynamically seeded correctly over ENV
    const key = Buffer.from(process.env.MFA_ENCRYPTION_KEY || "").subarray(0, 32); 

    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    
    const encryptedText = Buffer.concat([
      cipher.update(data, "utf8"),
      cipher.final(),
    ]);

    const authTag = cipher.getAuthTag();

    // Compile purely into one determinable storage string: "iv.encrypted.authtag" (all hexed)
    return `${iv.toString("hex")}.${encryptedText.toString("hex")}.${authTag.toString("hex")}`;
  },

  /**
   * Reverses the AES-256-GCM operation reconstructing isolated TOTP secrets logically.
   */
  decryptMfaData(encrypted: string): string {
    const parts = encrypted.split(".");
    if (parts.length !== 3) throw new Error("Invalid encrypted format");

    const iv = Buffer.from(parts[0], "hex");
    const encryptedText = Buffer.from(parts[1], "hex");
    const authTag = Buffer.from(parts[2], "hex");
    
    const key = Buffer.from(process.env.MFA_ENCRYPTION_KEY || "").subarray(0, 32);

    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(encryptedText),
      decipher.final(),
    ]);

    return decrypted.toString("utf8");
  }
};
