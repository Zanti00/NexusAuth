import { describe, it, expect, vi, beforeEach } from "vitest";
import { buildApp } from "../../src/app.js";
import { userRepository } from "../../src/repositories/user.repository.js";
import { CryptoUtils } from "../../src/utils/crypto.js";
import { redis } from "../../src/db/redis.js";

vi.mock("../../src/repositories/user.repository.js");
vi.mock("../../src/utils/crypto.js");
vi.mock("../../src/db/redis.js");
vi.mock("../../src/queues/mail.queue.js");

describe("Auth Stealth Behavior (Enumeration Prevention)", () => {
  let app: any;

  beforeEach(async () => {
    vi.clearAllMocks();
    app = await buildApp();
    
    // Default mocks for rate limiter and redis
    vi.mocked(redis.pipeline).mockReturnValue({
      zremrangebyscore: vi.fn(),
      zcard: vi.fn(),
      zrange: vi.fn(),
      exec: vi.fn().mockResolvedValue([[null, 1], [null, 0], [null, []]]),
    } as any);

    vi.mocked(redis.multi).mockReturnValue({
      zadd: vi.fn(),
      pexpire: vi.fn(),
      exec: vi.fn().mockResolvedValue([]),
    } as any);
  });

  describe("POST /auth/register", () => {
    it("should return 201 Created even if email already exists (Stealth)", async () => {
      const existingUser = { id: "real-id", email: "taken@test.com", username: "taken" };
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(existingUser as any);
      vi.mocked(CryptoUtils.hashPassword).mockResolvedValueOnce("hashed-password");

      const response = await app.inject({
        method: "POST",
        url: "/auth/register",
        payload: {
          email: "taken@test.com",
          username: "newuser",
          password: "password123",
        },
      });

      expect(response.statusCode).toBe(201);
      const body = JSON.parse(response.payload);
      expect(body.success).toBe(true);
      expect(body.data.user.id).toBeDefined();
      expect(body.data.user.id).not.toBe("real-id"); // Should be a random UUID
      expect(body.data.user.email).toBe("taken@test.com");
      
      // Verify honesty: hashPassword was still called for timing normalization
      expect(CryptoUtils.hashPassword).toHaveBeenCalledWith("password123");
      expect(userRepository.create).not.toHaveBeenCalled();
    });

    it("should return 201 Created even if username already exists (Stealth)", async () => {
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(null);
      const existingUser = { id: "real-id", email: "other@test.com", username: "taken" };
      vi.mocked(userRepository.findByUsername).mockResolvedValueOnce(existingUser as any);
      vi.mocked(CryptoUtils.hashPassword).mockResolvedValueOnce("hashed-password");

      const response = await app.inject({
        method: "POST",
        url: "/auth/register",
        payload: {
          email: "unique@test.com",
          username: "taken",
          password: "password123",
        },
      });

      expect(response.statusCode).toBe(201);
      const body = JSON.parse(response.payload);
      expect(body.success).toBe(true);
      expect(body.data.user.username).toBe("taken");
      expect(userRepository.create).not.toHaveBeenCalled();
    });
  });

  describe("POST /auth/forgot-password", () => {
    it("should return 200 OK even if email does not exist (Stealth)", async () => {
      vi.mocked(userRepository.findByEmail).mockResolvedValueOnce(null);

      const response = await app.inject({
        method: "POST",
        url: "/auth/forgot-password",
        payload: {
          email: "nonexistent@test.com",
        },
      });

      expect(response.statusCode).toBe(200);
      const body = JSON.parse(response.payload);
      expect(body.success).toBe(true);
      expect(body.message).toBe("If that address is registered, a reset link has been sent.");
      
      // Verify honesty: Service layer was called but controller swallowed the 404
      expect(userRepository.findByEmail).toHaveBeenCalledWith("nonexistent@test.com");
    });
  });
});
