import { vi } from "vitest";

// Common global test preparation
vi.mock("../../src/db/redis.js", () => {
  return {
    redis: {
      get: vi.fn(),
      set: vi.fn(),
      del: vi.fn(),
      incr: vi.fn(),
      pexpire: vi.fn(),
      pipeline: vi.fn().mockReturnValue({
        zremrangebyscore: vi.fn(),
        zcount: vi.fn(),
        exec: vi.fn().mockResolvedValue([[null, 1], [null, 0]]),
      }),
      multi: vi.fn().mockReturnValue({
        zadd: vi.fn(),
        pexpire: vi.fn(),
        exec: vi.fn().mockResolvedValue([]),
      }),
      zrange: vi.fn().mockResolvedValue([]),
    },
  };
});
