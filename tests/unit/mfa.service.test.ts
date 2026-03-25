import { describe, it, expect, vi, beforeEach } from "vitest";
import { mfaService } from "../../src/services/mfa.service.js";
import { userRepository } from "../../src/repositories/user.repository.js";
import { CryptoUtils } from "../../src/utils/crypto.js";
import { authenticator } from "otplib";

vi.mock("../../src/repositories/user.repository.js");
vi.mock("../../src/utils/crypto.js");

// Mock otplib
vi.mock("otplib", () => ({
  authenticator: {
    generateSecret: vi.fn(),
    keyuri: vi.fn(),
    verify: vi.fn(),
  }
}));

// Mock qrcode
vi.mock("qrcode", () => ({
  default: {
    toDataURL: vi.fn().mockResolvedValue("mock-qr-url")
  }
}));

describe("MfaService", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("enroll", () => {
    it("should generate proper QR urls and backup codes while leaving DB physically disabled logically", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: false } as any);
      vi.mocked(authenticator.generateSecret).mockReturnValue("mock-secret");
      vi.mocked(authenticator.keyuri).mockReturnValue("mock-uri");
      vi.mocked(CryptoUtils.encryptMfaData).mockReturnValue("encrypted-data");

      const result = await mfaService.enroll("id123", "test@test.com");

      expect(result.backupCodes.length).toBe(10);
      expect(result.qrCodeUrl).toBe("mock-qr-url");
      expect(userRepository.updateMfa).toHaveBeenCalledWith("id123", false, "encrypted-data");
    });
  });

  describe("verify", () => {
    it("should cleanly allow standard TOTP window verifications unlocking MFA constraints", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: false, mfa_secret: "encrypted" } as any);
      vi.mocked(CryptoUtils.decryptMfaData).mockReturnValue(JSON.stringify({ secret: "secret", backupCodes: [] }));
      vi.mocked(authenticator.verify).mockReturnValue(true);

      const result = await mfaService.verify("id123", "000000");

      expect(result).toBe(true);
      expect(userRepository.updateMfa).toHaveBeenCalledWith("id123", true, "encrypted");
    });

    it("should allow backup codes mapping naturally removing used components", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: true, mfa_secret: "encrypted" } as any);
      vi.mocked(CryptoUtils.decryptMfaData).mockReturnValue(JSON.stringify({ secret: "secret", backupCodes: ["backup123"] }));
      vi.mocked(authenticator.verify).mockReturnValue(false); // TOTP fails
      vi.mocked(CryptoUtils.encryptMfaData).mockReturnValue("new-encrypted-data");

      const result = await mfaService.verify("id123", "backup123");

      expect(result).toBe(true);
      expect(CryptoUtils.encryptMfaData).toHaveBeenCalledWith(JSON.stringify({ secret: "secret", backupCodes: [] }));
      expect(userRepository.updateMfa).toHaveBeenCalledWith("id123", true, "new-encrypted-data");
    });
  });

  describe("disable", () => {
    it("nullifies secrets wiping all access once verified completely natively", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: true, mfa_secret: "encrypted" } as any);
      vi.mocked(CryptoUtils.decryptMfaData).mockReturnValue(JSON.stringify({ secret: "secret", backupCodes: [] }));
      vi.mocked(authenticator.verify).mockReturnValue(true);

      const result = await mfaService.disable("id123", "000000");

      expect(result).toBe(true);
      // Ensure the physical data nullification works mapping back
      expect(userRepository.updateMfa).toHaveBeenCalledWith("id123", false, null);
    });
  });
});
