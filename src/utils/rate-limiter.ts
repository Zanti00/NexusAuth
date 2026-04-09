import { redis } from "../db/redis.js";
import { ChainableCommander } from "ioredis";

export interface RateLimitConfig {
  limit: number;
  windowMs: number;
}

export interface RateLimitStatus {
  allowed: boolean;
  retryAfter: number;
}

/**
 * Reusable sliding window rate limiter using Redis Sorted Sets.
 * Designed for a two-phase check-then-increment workflow to ensure atomicity.
 */
export class RateLimiter {
  /**
   * Checks the rate limit status without incrementing the counter (Dry Run).
   */
  static async getStatus(
    identifier: string,
    config: RateLimitConfig
  ): Promise<RateLimitStatus> {
    const { limit, windowMs } = config;
    const now = Date.now();
    const windowStart = now - windowMs;

    const pipeline = redis.pipeline();
    // Clean up stale entries and check count
    pipeline.zremrangebyscore(identifier, 0, windowStart);
    pipeline.zcard(identifier);
    // Get oldest timestamp for retryAfter calculation
    pipeline.zrange(identifier, 0, 0, "WITHSCORES");

    const results = await pipeline.exec();
    if (!results) throw new Error("Redis pipeline execution failed");

    const currentCount = (results[1][1] as number) || 0;

    if (currentCount >= limit) {
      const oldestEntry = results[2][1] as string[];
      let oldestTimestamp = now - windowMs;
      if (oldestEntry && oldestEntry.length === 2) {
        oldestTimestamp = parseInt(oldestEntry[1], 10);
      }

      const retryAfter = Math.ceil((oldestTimestamp + windowMs - now) / 1000);
      return { allowed: false, retryAfter: Math.max(0, retryAfter) };
    }

    return { allowed: true, retryAfter: 0 };
  }

  /**
   * Adds an increment command to the provided commander (multi/pipeline).
   * Does NOT execute the commander immediately.
   */
  static addIncrement(
    identifier: string,
    windowMs: number,
    commander: ChainableCommander
  ): void {
    const now = Date.now();
    const member = `${now}:${Math.random().toString(36).substring(2, 9)}`;
    commander.zadd(identifier, now, member);
    commander.pexpire(identifier, windowMs);
  }
}
