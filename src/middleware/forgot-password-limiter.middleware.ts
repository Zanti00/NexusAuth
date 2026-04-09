import { FastifyRequest, FastifyReply } from "fastify";
import { RateLimiter } from "../utils/rate-limiter.js";
import { redis } from "../db/redis.js";
import { config } from "../config/index.js";

const IP_CONFIG = {
  limit: 5,
  windowMs: 15 * 60 * 1000, // 15 minutes
};

const EMAIL_CONFIG = {
  limit: 3,
  windowMs: 60 * 60 * 1000, // 60 minutes
};

const GENERIC_MESSAGE = "If that address is registered, a reset link has been sent.";

/**
 * Two-layer rate limiter for the forgot-password endpoint.
 *
 * This implementation uses a two-phase "check-then-increment" workflow to ensure
 * that the IP rate limit is only penalized if the email rate limit check also passes.
 * Both counters are incremented atomically using a Redis transaction.
 */
export async function forgotPasswordLimiter(
  req: FastifyRequest,
  reply: FastifyReply
) {
  const ip = req.ip;
  const emailInput = (req.body as any)?.email;
  const normalizedEmail = typeof emailInput === "string" ? emailInput.trim().toLowerCase() : null;

  // 🛡️ SKIP IN DEVELOPMENT
  if (config.NODE_ENV === "development") {
    return;
  }

  const ipKey = `rl:fp:ip:${ip}`;
  const emailKey = normalizedEmail ? `rl:fp:email:${normalizedEmail}` : null;

  // 1. Dry Run Phase: Verify IP limit status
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

  // 2. Dry Run Phase: Verify Email limit status
  if (emailKey) {
    const emailStatus = await RateLimiter.getStatus(emailKey, EMAIL_CONFIG);
    if (!emailStatus.allowed) {
      // Stealth 200 to prevent email enumeration. 
      // We return early here WITHOUT incrementing the IP counter.
      return reply.status(200).send({
        success: true,
        message: GENERIC_MESSAGE,
      });
    }
  }

  // 3. Increment Phase: Atomic update of both counters only if both checks passed
  const multi = redis.multi();
  RateLimiter.addIncrement(ipKey, IP_CONFIG.windowMs, multi);
  if (emailKey) {
    RateLimiter.addIncrement(emailKey, EMAIL_CONFIG.windowMs, multi);
  }
  await multi.exec();
}
