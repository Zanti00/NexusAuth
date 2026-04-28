import { vi } from "vitest";

process.env.NODE_ENV = "test";
process.env.DATABASE_URL = "postgres://test:test@localhost:5432/test";
process.env.REDIS_URL = "redis://localhost:6379";
process.env.JWT_PRIVATE_KEY_PATH = "keys/private.pem";
process.env.JWT_PUBLIC_KEY_PATH = "keys/public.pem";
process.env.MFA_ENCRYPTION_KEY = "00000000000000000000000000000000"; // 32 chars
process.env.FRONTEND_URL = "http://localhost:3000";
process.env.SMTP_HOST = "localhost";
process.env.SMTP_USER = "test";
process.env.SMTP_PASS = "test";
process.env.SMTP_FROM = "test@test.com";
process.env.GOOGLE_CLIENT_ID = "test-client-id";
process.env.GOOGLE_CLIENT_SECRET = "test-client-secret";
process.env.GOOGLE_CALLBACK_URL = "http://localhost:3001/auth/google/callback";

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
        zcard: vi.fn(),
        zrange: vi.fn(),
        exec: vi.fn().mockResolvedValue([[null, 1], [null, 0], [null, []]]),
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
