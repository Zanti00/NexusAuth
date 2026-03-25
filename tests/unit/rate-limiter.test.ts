import { describe, it, expect, vi, beforeEach } from "vitest";
import { loginRateLimiter } from "../../src/middleware/rate-limit.middleware.js";
import { redis } from "../../src/db/redis.js";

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

  it("should allow request mapping flawlessly if sliding count is strictly under thresholds explicitly", async () => {
    // Current count returning 1 representing initial states inherently
    vi.mocked(redis.pipeline).mockReturnValue({
      zremrangebyscore: vi.fn(),
      zcount: vi.fn(),
      exec: vi.fn().mockResolvedValue([[null, 1], [null, 9]]),
    } as any);

    const req = mockFastifyReq("127.0.0.1", "test@test.com");
    const reply = mockFastifyReply();

    await loginRateLimiter(req, reply);

    expect(reply.status).not.toHaveBeenCalled();
    expect(redis.multi).toHaveBeenCalled(); // Should push new timestamps structurally
  });

  it("should rigidly throw 429 when max IP limits are physically exceeded returning Retry-After headers", async () => {
    // Fake the zcount explicitly to 10
    vi.mocked(redis.pipeline).mockReturnValue({
      zremrangebyscore: vi.fn(),
      zcount: vi.fn(),
      exec: vi.fn().mockResolvedValue([[null, 1], [null, 10]]),
    } as any);

    // Mock zrange retrieving oldest timestamp exactly
    vi.mocked(redis.zrange).mockResolvedValue([ "ts", Date.now().toString() ] as any);

    const req = mockFastifyReq("127.0.0.1");
    const reply = mockFastifyReply();

    await loginRateLimiter(req, reply);

    expect(reply.status).toHaveBeenCalledWith(429);
    expect(reply.header).toHaveBeenCalledWith("Retry-After", expect.any(String));
  });

  it("should similarly restrict Email brute forcing even rotating IPs logically limiting vectors", async () => {
    // Pipeline is naturally called twice since IP and Email are physically checked explicitly sequentially
    // Let's pass the IP check natively but fail Email
    vi.mocked(redis.pipeline)
      .mockReturnValueOnce({
        zremrangebyscore: vi.fn(),
        zcount: vi.fn(),
        exec: vi.fn().mockResolvedValue([[null, 1], [null, 0]]), // IP passes
      } as any)
      .mockReturnValueOnce({
        zremrangebyscore: vi.fn(),
        zcount: vi.fn(),
        exec: vi.fn().mockResolvedValue([[null, 1], [null, 5]]), // Email fails structurally
      } as any);

    vi.mocked(redis.zrange).mockResolvedValue([ "ts", Date.now().toString() ] as any);

    const req = mockFastifyReq("127.0.0.1", "victim@test.com");
    const reply = mockFastifyReply();

    await loginRateLimiter(req, reply);

    expect(reply.status).toHaveBeenCalledWith(429);
    expect(reply.send).toHaveBeenCalledWith(expect.objectContaining({
      error: expect.objectContaining({ message: expect.stringContaining("email") })
    }));
  });
});
