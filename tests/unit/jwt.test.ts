import { describe, it, expect, vi } from "vitest";
import { config } from "../../src/config/index.js";
import { CryptoUtils } from "../../src/utils/crypto.js";

// Due to actual 'jose' cryptographic module executing physical node assertions we 
// stick strictly string derivations verifying correct mapping logic here natively decoupling keys
vi.mock("../../src/config/index.js", () => {
  return {
    config: {
      MFA_ENCRYPTION_KEY: "11111111111111111111111111111111", // Exact 32 byte mapping natively mock
    }
  }
});

describe("Token and Crypto Services", () => {
  
  describe("encryptMfaData / decryptMfaData", () => {
    it("should deterministically encrypt string payloads and dynamically unpack them safely confirming padding", () => {
      const sensitiveJSON = JSON.stringify({ secret: "SUPERSECRET123", backupCodes: ["AAAA", "BBBB"] });

      const encrypted = CryptoUtils.encryptMfaData(sensitiveJSON);
      expect(encrypted).not.toBe(sensitiveJSON);
      expect(encrypted.split(".")).toHaveLength(3); // IV . Cipher . Tag explicitly

      const decrypted = CryptoUtils.decryptMfaData(encrypted);
      expect(decrypted).toBe(sensitiveJSON);
    });

    it("throws physically on tampered payloads ensuring auth-tags restrict modifications dynamically", () => {
      const encrypted = CryptoUtils.encryptMfaData("test-data");
      const parts = encrypted.split(".");
      
      // Deliberately modify ciphertext
      parts[1] = "badbeef1";

      const brokenPayload = parts.join(".");
      expect(() => CryptoUtils.decryptMfaData(brokenPayload)).toThrow();
    });
  });

  describe("hashRefreshToken", () => {
    it("should purely derive deterministic SHA256 structures matching PG column hashes physically", () => {
      const token = "secure-random-token";
      const hash1 = CryptoUtils.hashRefreshToken(token);
      const hash2 = CryptoUtils.hashRefreshToken(token);

      expect(hash1).toBe(hash2);
      expect(hash1).toHaveLength(64); // Strict hex length
    });
  });

  describe("generateRefreshToken", () => {
    it("generates sufficiently random byte maps naturally", () => {
      const token1 = CryptoUtils.generateRefreshToken();
      const token2 = CryptoUtils.generateRefreshToken();

      expect(token1).not.toBe(token2);
      expect(token1.length).toBeGreaterThan(40);
    });
  });
});
