import { FastifyRequest, FastifyReply } from "fastify";
import { RateLimiter } from "../utils/rate-limiter.js";
import { redis } from "../db/redis.js";
import { config } from "../config/index.js";

// Constraints
const IP_CONFIG = {
  limit: 100, // bring this back to 10 after testing
  windowMs: 15 * 60 * 1000, // 15 minutes
};

/**
 * IP-level rate limiter for the login endpoint.
 * Shield for the CPU to prevent massive brute-force attacks from a single source.
 * Email-level limiting is handled in the AuthService for better anti-enumeration.
 */
export async function loginRateLimiter(
  req: FastifyRequest,
  reply: FastifyReply,
) {
  const ip = req.ip;

  // 🛡️ SKIP IN DEVELOPMENT
  if (config.NODE_ENV === "development") {
    return;
  }

  if (!ip) return;

  const ipKey = `rl:login:ip:${ip}`;

  // 1. Check IP limit status (Dry Run)
  const status = await RateLimiter.getStatus(ipKey, IP_CONFIG);

  if (!status.allowed) {
    reply.header("Retry-After", status.retryAfter.toString());
    return reply.status(429).send({
      success: false,
      error: {
        code: "RATE_LIMIT_EXCEEDED",
        message:
          "Too many login attempts from this IP. Please try again later.",
        retryAfter: status.retryAfter,
      },
    });
  }

  // 2. Increment IP counter
  const multi = redis.multi();
  RateLimiter.addIncrement(ipKey, IP_CONFIG.windowMs, multi);
  await multi.exec();
}
