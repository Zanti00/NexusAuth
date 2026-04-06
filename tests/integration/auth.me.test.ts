import { describe, it, expect, vi, beforeEach } from "vitest";
import { buildApp } from "../../src/app.js";
import { userRepository } from "../../src/repositories/user.repository.js";
import { JwtUtils } from "../../src/utils/jwt.js";
import { redis } from "../../src/db/redis.js";

vi.mock("../../src/repositories/user.repository.js");
vi.mock("../../src/utils/jwt.js");
vi.mock("../../src/db/redis.js", () => ({
  redis: {
    get: vi.fn(),
  },
}));

describe("GET /auth/me", () => {
  let app: any;

  beforeEach(async () => {
    vi.clearAllMocks();
    app = await buildApp();
  });

  it("should return 401 Unauthorized if no token is provided", async () => {
    const response = await app.inject({
      method: "GET",
      url: "/auth/me",
      headers: {
        host: "127.0.0.1",
      },
    });

    expect(response.statusCode).toBe(401);
    const body = JSON.parse(response.payload);
    expect(body.error.message).toContain("Missing or invalid authentication token");
  });

  it("should return 200 OK and user profile if a valid token is provided", async () => {
    const mockUserPayload = {
      userId: "user-123",
      roles: ["user"],
      permissions: ["read:profile"],
      mfaPassed: true,
      isVerified: true,
    };

    const mockUser = {
      id: "user-123",
      email: "test@example.com",
      username: "testuser",
      google_id: null,
      mfa_enabled: false,
      is_verified: true,
      created_at: new Date(),
      updated_at: new Date(),
    };

    vi.mocked(JwtUtils.verifyAccessToken).mockResolvedValueOnce(mockUserPayload as any);
    vi.mocked(redis.get).mockResolvedValueOnce(null); // Not revoked
    vi.mocked(userRepository.findById).mockResolvedValueOnce(mockUser as any);
    userRepository.constructor.prototype.constructor.toSafeUser = vi.fn().mockReturnValue({
      id: mockUser.id,
      email: mockUser.email,
      username: mockUser.username,
      google_id: mockUser.google_id,
      mfa_enabled: mockUser.mfa_enabled,
      is_verified: mockUser.is_verified,
      created_at: mockUser.created_at,
      updated_at: mockUser.updated_at,
    });

    const response = await app.inject({
      method: "GET",
      url: "/auth/me",
      headers: {
        host: "127.0.0.1",
        authorization: "Bearer valid-token",
      },
    });

    expect(response.statusCode).toBe(200);
    const body = JSON.parse(response.payload);
    expect(body.success).toBe(true);
    expect(body.data.user.id).toBe("user-123");
    expect(body.data.user.username).toBe("testuser");
    expect(body.data.user.email).toBe("test@example.com");
  });
});
