import { redis } from "../db/redis.js";
import { config } from "../config/index.js";
import { AppError } from "../utils/errors.js";

export class RateLimiterService {
  /**
   * Checks and restricts the login attempts based on IP address and optionally email.
   * Uses Redis sliding scale / simple increment counting.
   */
  public async checkLoginRateLimit(ip: string, email?: string): Promise<void> {
    // If we have an email, we can limit by email as well, otherwise just IP
    const key = `ratelimit:login:${ip}${email ? `:${email}` : ""}`;
    
    const current = await redis.incr(key);
    
    // Set expiry on first hit
    if (current === 1) {
      await redis.pexpire(key, config.RATE_LIMIT_LOGIN_WINDOW_MS);
    }

    if (current > config.RATE_LIMIT_LOGIN_MAX) {
      throw AppError.tooManyRequests(
        "Too many login attempts. Please try again later."
      );
    }
  }

  /**
   * Clears the rate limit count on successful login.
   */
  public async clearLoginRateLimit(ip: string, email?: string): Promise<void> {
    const key = `ratelimit:login:${ip}${email ? `:${email}` : ""}`;
    await redis.del(key);
  }
}

export const rateLimiterService = new RateLimiterService();
