import { describe, it, expect, vi, beforeEach } from "vitest";
import { authService } from "../../src/services/auth.service.js";
import { userRepository } from "../../src/repositories/user.repository.js";
import { passwordResetRepository } from "../../src/repositories/password-reset.repository.js";
import { refreshTokenRepository } from "../../src/repositories/refresh-token.repository.js";
import { CryptoUtils } from "../../src/utils/crypto.js";
import { EmailProducer } from "../../src/queues/mail.queue.js";
import { AppError } from "../../src/utils/errors.js";

vi.mock("../../src/repositories/user.repository.js");
vi.mock("../../src/repositories/password-reset.repository.js");
vi.mock("../../src/repositories/refresh-token.repository.js");
vi.mock("../../src/utils/crypto.js");
vi.mock("../../src/queues/mail.queue.js");

describe("AuthService - Forgot/Reset Password", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("forgotPassword", () => {
    it("should throw 404 Not Found if user not found", async () => {
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(null);

      const promise = authService.forgotPassword({ email: "nonexistent@test.com" });

      await expect(promise).rejects.toThrow(AppError);
      await expect(promise).rejects.toMatchObject({ statusCode: 404, message: "No account found with that email address" });
      expect(passwordResetRepository.create).not.toHaveBeenCalled();
      expect(EmailProducer.addPasswordResetEmail).not.toHaveBeenCalled();
    });

    it("should create reset record and queue email if user exists", async () => {
      const mockUser = { id: "u123", email: "user@test.com" };
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(mockUser as any);
      vi.mocked(CryptoUtils.generateRandomToken).mockReturnValueOnce("raw-token");
      vi.mocked(CryptoUtils.hashToken).mockReturnValueOnce("hashed-token");

      await authService.forgotPassword({ email: "user@test.com" });

      expect(passwordResetRepository.create).toHaveBeenCalledWith(expect.objectContaining({
        user_id: "u123",
        token_hash: "hashed-token",
      }));
      expect(EmailProducer.addPasswordResetEmail).toHaveBeenCalledWith("user@test.com", "raw-token");
    });
  });

  describe("resetPassword", () => {
    it("should throw error if token is invalid or expired", async () => {
      vi.mocked(CryptoUtils.hashToken).mockReturnValueOnce("hashed-token");
      vi.mocked(passwordResetRepository.findValidToken).mockResolvedValueOnce(null);

      await expect(authService.resetPassword({ token: "invalid", password: "new-password" }))
        .rejects.toThrow(AppError);
    });

    it("should update password, mark token as used, and revoke refresh tokens", async () => {
      const mockResetRecord = { id: "r123", user_id: "u123" };
      vi.mocked(CryptoUtils.hashToken).mockReturnValueOnce("hashed-token");
      vi.mocked(passwordResetRepository.findValidToken).mockResolvedValueOnce(mockResetRecord as any);
      vi.mocked(CryptoUtils.hashPassword).mockResolvedValueOnce("new-hash");

      await authService.resetPassword({ token: "valid-token", password: "new-password" });

      expect(userRepository.updatePassword).toHaveBeenCalledWith("u123", "new-hash");
      expect(passwordResetRepository.markAsUsed).toHaveBeenCalledWith("r123");
      expect(refreshTokenRepository.revokeAllForUser).toHaveBeenCalledWith("u123");
    });
  });
});
