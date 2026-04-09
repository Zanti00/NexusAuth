import { describe, it, expect, vi, beforeEach } from "vitest";
import { mfaService } from "../../src/services/mfa.service.js";
import { userRepository } from "../../src/repositories/user.repository.js";
import { CryptoUtils } from "../../src/utils/crypto.js";
const { mockGenerateSecret, mockGenerateURI, mockVerify } = vi.hoisted(() => ({
  mockGenerateSecret: vi.fn(),
  mockGenerateURI: vi.fn(),
  mockVerify: vi.fn(),
}));

vi.mock("../../src/repositories/user.repository.js");
vi.mock("../../src/utils/crypto.js");

// Mock otplib
vi.mock("otplib", () => ({
  generateSecret: mockGenerateSecret,
  generateURI: mockGenerateURI,
  verify: mockVerify,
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
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: false, mfa_secret: null } as any);
      mockGenerateSecret.mockReturnValue("mock-secret");
      mockGenerateURI.mockReturnValue("mock-uri");
      vi.mocked(CryptoUtils.encryptMfaData).mockReturnValue("encrypted-data");

      const result = await mfaService.enroll("id123");

      expect(result.backupCodes.length).toBe(10);
      expect(result.qrCodeUrl).toBe("mock-qr-url");
      expect(userRepository.updateMfa).toHaveBeenCalledWith("id123", false, "encrypted-data");
    });

    it("should reuse the existing secret if enrollment is already in progress", async () => {
      const existingMetadata = { secret: "existing-secret", backupCodes: ["code1", "code2"] };
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ 
        mfa_enabled: false, 
        mfa_secret: "existing-encrypted-data",
        email: "test@test.com" 
      } as any);
      vi.mocked(CryptoUtils.decryptMfaData).mockReturnValue(JSON.stringify(existingMetadata));
      mockGenerateURI.mockReturnValue("mock-uri");

      const result = await mfaService.enroll("id123");

      expect(result.secret).toBe("existing-secret");
      expect(result.backupCodes).toEqual(["code1", "code2"]);
      expect(mockGenerateSecret).not.toHaveBeenCalled();
      expect(userRepository.updateMfa).not.toHaveBeenCalled();
    });
  });

  describe("verify", () => {
    it("should cleanly allow standard TOTP window verifications unlocking MFA constraints", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: false, mfa_secret: "encrypted" } as any);
      vi.mocked(CryptoUtils.decryptMfaData).mockReturnValue(JSON.stringify({ secret: "secret", backupCodes: ["code1"] }));
      mockVerify.mockResolvedValue({ valid: true });

      const result = await mfaService.verify("id123", "000000");

      expect(result.backupCodes).toEqual(["code1"]);
      expect(userRepository.updateMfa).toHaveBeenCalledWith("id123", true, "encrypted");
    });

    it("should allow backup codes mapping naturally removing used components", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: true, mfa_secret: "encrypted" } as any);
      vi.mocked(CryptoUtils.decryptMfaData).mockReturnValue(JSON.stringify({ secret: "secret", backupCodes: ["backup123"] }));
      mockVerify.mockResolvedValue({ valid: false }); // TOTP fails
      vi.mocked(CryptoUtils.encryptMfaData).mockReturnValue("new-encrypted-data");

      const result = await mfaService.verify("id123", "backup123");

      expect(result.backupCodes).toEqual([]);
      expect(CryptoUtils.encryptMfaData).toHaveBeenCalledWith(JSON.stringify({ secret: "secret", backupCodes: [] }));
      expect(userRepository.updateMfa).toHaveBeenCalledWith("id123", true, "new-encrypted-data");
    });

    it("should throw error if both TOTP and backup codes are invalid", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: true, mfa_secret: "encrypted" } as any);
      vi.mocked(CryptoUtils.decryptMfaData).mockReturnValue(JSON.stringify({ secret: "secret", backupCodes: ["backup123"] }));
      mockVerify.mockResolvedValue({ valid: false }); // TOTP fails

      await expect(mfaService.verify("id123", "wrong-code")).rejects.toThrow("Invalid MFA code");
    });
  });

  describe("disable", () => {
    it("nullifies secrets wiping all access once verified completely natively", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce({ mfa_enabled: true, mfa_secret: "encrypted" } as any);
      vi.mocked(CryptoUtils.decryptMfaData).mockReturnValue(JSON.stringify({ secret: "secret", backupCodes: [] }));
      mockVerify.mockResolvedValue({ valid: true });

      const result = await mfaService.disable("id123", "000000");

      expect(result).toBe(true);
      // Ensure the physical data nullification works mapping back
      expect(userRepository.updateMfa).toHaveBeenCalledWith("id123", false, null);
    });
  });
});
