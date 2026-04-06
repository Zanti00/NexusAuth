import { describe, it, expect, vi, beforeEach } from "vitest";
import { authService } from "../../src/services/auth.service.js";
import { userRepository } from "../../src/repositories/user.repository.js";
import { refreshTokenRepository } from "../../src/repositories/refresh-token.repository.js";
import { rbacRepository } from "../../src/repositories/rbac.repository.js";
import { CryptoUtils } from "../../src/utils/crypto.js";
import { JwtUtils } from "../../src/utils/jwt.js";
import { AppError } from "../../src/utils/errors.js";

vi.mock("../../src/repositories/user.repository.js");
vi.mock("../../src/repositories/refresh-token.repository.js");
vi.mock("../../src/repositories/rbac.repository.js");
vi.mock("../../src/utils/crypto.js");
vi.mock("../../src/utils/jwt.js");

describe("AuthService", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("register", () => {
    it("should return fake UUID pretending success if email already exists", async () => {
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce({ id: "123", email: "test@test.com" } as any);
      
      const result = await authService.register({ email: "test@test.com", password: "password" });
      
      expect(result.id).toBeDefined();
      expect(result.id).not.toBe("123"); // Fake random ID mitigating enum
      expect(userRepository.create).not.toHaveBeenCalled();
    });

    it("should successfully create user securely hashing password", async () => {
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(null);
      vi.mocked(CryptoUtils.hashPassword).mockResolvedValueOnce("hashed");
      
      const mockedUser = { id: "new-user-id", email: "new@test.com", mfa_enabled: false, created_at: new Date(), updated_at: new Date() };
      vi.mocked(userRepository.create).mockResolvedValueOnce(mockedUser as any);
      userRepository.constructor.prototype.constructor.toSafeUser = vi.fn().mockReturnValue(mockedUser);

      const result = await authService.register({ email: "new@test.com", password: "password" });
      
      expect(CryptoUtils.hashPassword).toHaveBeenCalledWith("password");
      expect(userRepository.create).toHaveBeenCalled();
      expect(result.id).toBe("new-user-id");
    });
  });

  describe("login", () => {
    it("should throw 403 Forbidden 'Invalid Credentials' silently doing bcrypt compare on absent users to prevent timing attacks", async () => {
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(null);
      vi.mocked(CryptoUtils.hashPassword).mockResolvedValueOnce("dummy-hash-consume-cpu");

      const promise = authService.login({ email: "x@test.com", password: "pwd" }, "127.0.0.1");
      
      await expect(promise).rejects.toThrow(AppError);
      await expect(promise).rejects.toMatchObject({ statusCode: 403, message: "Invalid Credentials" });
      
      expect(CryptoUtils.hashPassword).toHaveBeenCalledWith("pwd"); // Time normalization check
    });

    it("should throw 403 Forbidden 'Invalid Credentials' on incorrect password", async () => {
      const mockUser = { id: "u123", email: "y@test.com", password_hash: "hash", is_verified: true };
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(mockUser as any);
      vi.mocked(CryptoUtils.comparePassword).mockResolvedValueOnce(false);

      const promise = authService.login({ email: "y@test.com", password: "pwd" }, "127.0.0.1");

      await expect(promise).rejects.toThrow(AppError);
      await expect(promise).rejects.toMatchObject({ statusCode: 403, message: "Invalid Credentials" });
    });

    it("should throw 403 Forbidden 'Invalid Credentials' on unverified email status", async () => {
      const mockUser = { id: "u123", email: "y@test.com", password_hash: "hash", is_verified: false };
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(mockUser as any);
      vi.mocked(CryptoUtils.comparePassword).mockResolvedValueOnce(true);

      const promise = authService.login({ email: "y@test.com", password: "pwd" }, "127.0.0.1");

      await expect(promise).rejects.toThrow(AppError);
      await expect(promise).rejects.toMatchObject({ statusCode: 403, message: "Invalid Credentials" });
    });

    it("should return full AuthTokens on valid credential matched mappings and verified email", async () => {
      const mockUser = { id: "u123", email: "y@test.com", password_hash: "hash", mfa_enabled: false, is_verified: true };
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(mockUser as any);
      vi.mocked(CryptoUtils.comparePassword).mockResolvedValueOnce(true);
      vi.mocked(rbacRepository.getUserRolesAndPermissions).mockResolvedValueOnce({ roles: [], permissions: [] });
      vi.mocked(JwtUtils.signAccessToken).mockResolvedValueOnce("mock-jwt");
      vi.mocked(CryptoUtils.generateRefreshToken).mockReturnValueOnce("raw-refresh");
      vi.mocked(CryptoUtils.hashRefreshToken).mockReturnValueOnce("hashed-refresh");

      const result = await authService.login({ email: "y@test.com", password: "pwd" }, "127.0.0.1");

      expect(result.accessToken).toBe("mock-jwt");
      expect(result.refreshToken).toBe("raw-refresh");
      expect(JwtUtils.signAccessToken).toHaveBeenCalled();
      expect(refreshTokenRepository.create).toHaveBeenCalled();
    });
  });

  describe("refresh", () => {
    it("should brutally execute revokeAllForUser upon detecting replay attacks of dead single-use tokens", async () => {
      vi.mocked(CryptoUtils.hashRefreshToken).mockReturnValue("hash");
      vi.mocked(refreshTokenRepository.findActiveToken).mockResolvedValueOnce(null);
      vi.mocked(refreshTokenRepository.findByHash).mockResolvedValueOnce({ revoked: true, user_id: "userId" } as any);

      await expect(authService.refresh("reused-token")).rejects.toThrow(AppError);
      expect(refreshTokenRepository.revokeAllForUser).toHaveBeenCalledWith("userId");
    });
  });

  describe("getProfile", () => {
    it("should throw 404 User not found if user does not exist", async () => {
      vi.mocked(userRepository.findById).mockResolvedValueOnce(null);

      const promise = authService.getProfile("non-existent");

      await expect(promise).rejects.toThrow(AppError);
      await expect(promise).rejects.toMatchObject({ statusCode: 404, message: "User not found" });
    });

    it("should return SafeUser if user exists", async () => {
      const mockUser = { id: "u123", email: "test@test.com", username: "tester" };
      vi.mocked(userRepository.findById).mockResolvedValueOnce(mockUser as any);
      userRepository.constructor.prototype.constructor.toSafeUser = vi.fn().mockReturnValue(mockUser);

      const result = await authService.getProfile("u123");

      expect(result.id).toBe("u123");
      expect(result.username).toBe("tester");
    });
  });
});
