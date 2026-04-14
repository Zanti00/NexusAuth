import { FastifyRequest, FastifyReply } from "fastify";
import { RateLimiter } from "../utils/rate-limiter.js";
import { redis } from "../db/redis.js";
import { config } from "../config/index.js";

const IP_CONFIG = {
  limit: 5,
  windowMs: 15 * 60 * 1000, // 15 minutes
};

/**
 * IP-level rate limiter for the forgot-password endpoint.
 * This acts as a first-line of defense against automated bot attacks.
 * Business-level email rate limiting is handled in the AuthService.
 */
export async function forgotPasswordLimiter(
  req: FastifyRequest,
  reply: FastifyReply,
) {
  const ip = req.ip;

  // 🛡️ SKIP IN DEVELOPMENT (remove this when in demo)
  // if (config.NODE_ENV === "development") {
  //   return;
  // }

  const ipKey = `rl:fp:ip:${ip}`;

  // 1. Verify IP limit status
  const ipStatus = await RateLimiter.getStatus(ipKey, IP_CONFIG);
  if (!ipStatus.allowed) {
    reply.header("Retry-After", ipStatus.retryAfter.toString());
    return reply.status(429).send({
      success: false,
      error: {
        code: "RATE_LIMIT_EXCEEDED",
        message: "Too many attempts from this IP. Please try again later.",
        retryAfter: ipStatus.retryAfter,
      },
    });
  }

  // 2. Increment IP counter
  const multi = redis.multi();
  RateLimiter.addIncrement(ipKey, IP_CONFIG.windowMs, multi);
  await multi.exec();
}
