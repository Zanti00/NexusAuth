import { FastifyRequest, FastifyReply } from "fastify";
import { redis } from "../db/redis.js";
import { config } from "../config/index.js";

// Constraints
const IP_LIMIT = 10;
const EMAIL_LIMIT = 5;
const WINDOW_MS = 15 * 60 * 1000; // 15 minutes

/**
 * Validates a sliding window rate limit using Redis Sorted Sets
 */
async function checkSlidingWindow(
  key: string,
  limit: number,
  windowMs: number,
): Promise<{ allowed: boolean; remainingMs: number }> {
  const now = Date.now();
  const windowStart = now - windowMs;

  const pipeline = redis.pipeline();
  pipeline.zremrangebyscore(key, 0, windowStart);
  pipeline.zcount(key, "-inf", "+inf");

  const results = await pipeline.exec();
  const currentCount = results?.[1]?.[1] as number;

  if (currentCount >= limit) {
    // Determine oldest timestamp physically tracked currently to calculate accurate retry time
    const oldestArray = await redis.zrange(key, 0, 0, "WITHSCORES");
    let oldestTimestamp = now;
    if (oldestArray.length === 2) {
      oldestTimestamp = parseInt(oldestArray[1], 10);
    }
    const remainingMs = Math.max(0, oldestTimestamp + windowMs - now);
    return { allowed: false, remainingMs };
  }

  // Allowed: Insert new timestamp
  const multi = redis.multi();
  multi.zadd(
    key,
    now,
    now.toString() + "-" + Math.random().toString(36).substring(7),
  );
  multi.pexpire(key, windowMs);
  await multi.exec();

  return { allowed: true, remainingMs: 0 };
}

export async function loginRateLimiter(
  req: FastifyRequest,
  reply: FastifyReply,
) {
  const ip = req.ip;
  const email = (req.body as any)?.email;

  // 🛡️ SKIP IN DEVELOPMENT
  if (config.NODE_ENV === "development") {
    return;
  }

  // Track the IP usage limit aggressively
  if (ip) {
    const ipKey = `ratelimit:login:ip:${ip}`;
    const ipCheck = await checkSlidingWindow(ipKey, IP_LIMIT, WINDOW_MS);
    if (!ipCheck.allowed) {
      const retrySeconds = Math.ceil(ipCheck.remainingMs / 1000);
      reply.header("Retry-After", retrySeconds.toString());
      return reply.status(429).send({
        success: false,
        error: {
          code: "RATE_LIMIT_EXCEEDED",
          message:
            "Too many login attempts from this IP. Please try again later.",
        },
      });
    }
  }

  // Track the Email usage limit precisely
  if (email) {
    const emailKey = `ratelimit:login:email:${email}`;
    const emailCheck = await checkSlidingWindow(
      emailKey,
      EMAIL_LIMIT,
      WINDOW_MS,
    );
    if (!emailCheck.allowed) {
      const retrySeconds = Math.ceil(emailCheck.remainingMs / 1000);
      reply.header("Retry-After", retrySeconds.toString());
      return reply.status(429).send({
        success: false,
        error: {
          code: "RATE_LIMIT_EXCEEDED",
          message:
            "Too many login attempts for this email. Please try again later.",
        },
      });
    }
  }
}
