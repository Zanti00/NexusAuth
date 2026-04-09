import { describe, it, expect, vi, beforeEach } from "vitest";
import { mfaRateLimiter } from "../../src/middleware/mfa-limiter.middleware.js";
import { redis } from "../../src/db/redis.js";
import { JwtUtils } from "../../src/utils/jwt.js";
import { config } from "../../src/config/index.js";

vi.mock("../../src/db/redis.js", () => ({
  redis: {
    pipeline: vi.fn(),
    multi: vi.fn(),
    get: vi.fn(),
  },
}));

vi.mock("../../src/utils/jwt.js", () => ({
  JwtUtils: {
    verifyMfaToken: vi.fn(),
  },
}));

describe("mfaRateLimiter", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    config.NODE_ENV = "production"; // Ensure limiter is active
    
    // Mock pipeline
    const pipelineMock = {
      zremrangebyscore: vi.fn().mockReturnThis(),
      zcard: vi.fn().mockReturnThis(),
      zrange: vi.fn().mockReturnThis(),
      exec: vi.fn().mockResolvedValue([[null, 0], [null, 0], [null, []]]),
    };
    vi.mocked(redis.pipeline).mockReturnValue(pipelineMock as any);

    // Mock multi
    const multiMock = {
      zadd: vi.fn().mockReturnThis(),
      pexpire: vi.fn().mockReturnThis(),
      exec: vi.fn().mockResolvedValue([]),
    };
    vi.mocked(redis.multi).mockReturnValue(multiMock as any);
  });

  const mockReq = (overrides = {}) => ({
    ip: "1.2.3.4",
    body: {},
    user: undefined,
    ...overrides,
  } as any);

  const mockReply = () => {
    const reply: any = {};
    reply.status = vi.fn().mockReturnValue(reply);
    reply.send = vi.fn().mockReturnValue(reply);
    reply.header = vi.fn().mockReturnValue(reply);
    return reply;
  };

  it("should allow request and increment when under limit (mfaToken flow)", async () => {
    vi.mocked(JwtUtils.verifyMfaToken).mockResolvedValue({ userId: "user-123" } as any);
    const req = mockReq({ body: { mfaToken: "valid-token" } });
    const reply = mockReply();

    await mfaRateLimiter(req, reply);

    expect(redis.multi).toHaveBeenCalled();
    expect(vi.mocked(redis.multi)().zadd).toHaveBeenCalledWith(
      expect.stringContaining("user:user-123"),
      expect.any(Number),
      expect.any(String)
    );
  });

  it("should allow request and increment when under limit (authenticated flow)", async () => {
    const req = mockReq({ user: { userId: "user-456" } });
    const reply = mockReply();

    await mfaRateLimiter(req, reply);

    expect(redis.multi).toHaveBeenCalled();
    expect(vi.mocked(redis.multi)().zadd).toHaveBeenCalledWith(
      expect.stringContaining("user:user-456"),
      expect.any(Number),
      expect.any(String)
    );
  });

  it("should block when IP limit is exceeded", async () => {
    vi.mocked(redis.pipeline).mockReturnValue({
      zremrangebyscore: vi.fn().mockReturnThis(),
      zcard: vi.fn().mockReturnThis(),
      zrange: vi.fn().mockReturnThis(),
      exec: vi.fn().mockResolvedValue([[null, 0], [null, 10], [null, ["ts", "12345"]]]),
    } as any);

    const req = mockReq();
    const reply = mockReply();

    await expect(mfaRateLimiter(req, reply)).rejects.toThrow("Too many MFA attempts from this IP");
    expect(reply.header).toHaveBeenCalledWith("Retry-After", expect.any(String));
  });

  it("should block when User limit is exceeded", async () => {
    vi.mocked(redis.pipeline).mockReturnValueOnce({
      zremrangebyscore: vi.fn().mockReturnThis(),
      zcard: vi.fn().mockReturnThis(),
      zrange: vi.fn().mockReturnThis(),
      exec: vi.fn().mockResolvedValue([[null, 0], [null, 0], [null, []]]), // IP passes
    } as any).mockReturnValueOnce({
      zremrangebyscore: vi.fn().mockReturnThis(),
      zcard: vi.fn().mockReturnThis(),
      zrange: vi.fn().mockReturnThis(),
      exec: vi.fn().mockResolvedValue([[null, 0], [null, 5], [null, ["ts", "12345"]]]), // User fails
    } as any);

    const req = mockReq({ user: { userId: "user-limit" } });
    const reply = mockReply();

    await expect(mfaRateLimiter(req, reply)).rejects.toThrow("Too many failed MFA attempts");
    expect(reply.header).toHaveBeenCalledWith("Retry-After", expect.any(String));
  });
});
