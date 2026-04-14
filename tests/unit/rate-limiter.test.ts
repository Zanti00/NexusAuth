import { describe, it, expect, vi, beforeEach } from "vitest";
import { loginRateLimiter } from "../../src/middleware/login-limiter.middleware.js";
import { redis } from "../../src/db/redis.js";
import { RateLimiter } from "../../src/utils/rate-limiter.js";

// Mock RateLimiter utility
vi.mock("../../src/utils/rate-limiter.js", () => ({
  RateLimiter: {
    getStatus: vi.fn(),
    addIncrement: vi.fn(),
  },
}));

describe("loginRateLimiter", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const mockFastifyReq = (ip: string, email?: string) => ({
    ip,
    body: { email }
  } as any);

  const mockFastifyReply = () => {
    const reply: any = {};
    reply.status = vi.fn().mockReturnValue(reply);
    reply.send = vi.fn().mockReturnValue(reply);
    reply.header = vi.fn().mockReturnValue(reply);
    return reply;
  };

  it("should allow request if IP is under the limit", async () => {
    vi.mocked(RateLimiter.getStatus).mockResolvedValue({ allowed: true, retryAfter: 0 });

    const req = mockFastifyReq("127.0.0.1", "test@test.com");
    const reply = mockFastifyReply();

    await loginRateLimiter(req, reply);

    expect(reply.status).not.toHaveBeenCalled();
    expect(RateLimiter.addIncrement).toHaveBeenCalled();
  });

  it("should return 429 when IP limit is exceeded", async () => {
    vi.mocked(RateLimiter.getStatus).mockResolvedValue({ allowed: false, retryAfter: 60 });

    const req = mockFastifyReq("127.0.0.1");
    const reply = mockFastifyReply();

    await loginRateLimiter(req, reply);

    expect(reply.status).toHaveBeenCalledWith(429);
    expect(reply.header).toHaveBeenCalledWith("Retry-After", "60");
    expect(reply.send).toHaveBeenCalledWith(expect.objectContaining({
      error: expect.objectContaining({
        code: "RATE_LIMIT_EXCEEDED",
        message: expect.stringContaining("IP"),
      }),
    }));
  });

  it("should NOT handle Email rate limiting (now handled in AuthService)", async () => {
    // We only expect one call to RateLimiter.getStatus (for IP)
    vi.mocked(RateLimiter.getStatus).mockResolvedValue({ allowed: true, retryAfter: 0 });

    const req = mockFastifyReq("127.0.0.1", "victim@test.com");
    const reply = mockFastifyReply();

    await loginRateLimiter(req, reply);

    // Verify it only checked IP (1 call)
    expect(RateLimiter.getStatus).toHaveBeenCalledTimes(1);
    expect(RateLimiter.getStatus).toHaveBeenCalledWith(expect.stringContaining("ip"), expect.any(Object));
  });
});
