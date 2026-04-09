import { FastifyRequest, FastifyReply } from "fastify";
import { RateLimiter } from "../utils/rate-limiter.js";
import { AppError } from "../utils/errors.js";
import { JwtUtils } from "../utils/jwt.js";
import { config } from "../config/index.js";
import { redis } from "../db/redis.js";

const MFA_LIMIT = 5;
const MFA_WINDOW_MS = 5 * 60 * 1000; // 5 minutes

/**
 * Specifically protects the MFA verification endpoint from brute force.
 * Uses both IP-based and User-ID based sliding window limits.
 * 
 * Target endpoints:
 * 1. /auth/mfa/verify (Login flow, uses mfaToken)
 * 2. /auth/mfa/enroll/verify (Admin flow, uses req.user)
 * 3. /auth/mfa/disable (Admin flow, uses req.user)
 */
export async function mfaRateLimiter(req: FastifyRequest, reply: FastifyReply) {
  const ip = req.ip;
  const { mfaToken } = req.body as { mfaToken?: string };
  let userId: string | undefined;

  // 🛡️ SKIP IN DEVELOPMENT
  if (config.NODE_ENV === "development") {
    return;
  }

  // 1. Resolve User Identity
  if (req.user) {
    userId = req.user.userId;
  } else if (mfaToken) {
    try {
      const payload = await JwtUtils.verifyMfaToken(mfaToken);
      userId = payload.userId;
    } catch (err) {
      // If mfaToken is invalid, we can only rely on IP-based limiting.
      // The controller will handle the 401 for the invalid token.
    }
  }

  const ipKey = `ratelimit:mfa:ip:${ip}`;
  const userKey = userId ? `ratelimit:mfa:user:${userId}` : null;

  // 2. CHECK PHASE (Dry Run)
  
  // A. Check IP limit
  if (ip) {
    const ipStatus = await RateLimiter.getStatus(ipKey, {
      limit: MFA_LIMIT * 2,
      windowMs: MFA_WINDOW_MS,
    });

    if (!ipStatus.allowed) {
      reply.header("Retry-After", ipStatus.retryAfter.toString());
      throw AppError.tooManyRequests(
        "Too many MFA attempts from this IP. Please try again later.",
      );
    }
  }

  // B. Check User limit
  if (userKey) {
    const userStatus = await RateLimiter.getStatus(userKey, {
      limit: MFA_LIMIT,
      windowMs: MFA_WINDOW_MS,
    });

    if (!userStatus.allowed) {
      reply.header("Retry-After", userStatus.retryAfter.toString());
      throw AppError.tooManyRequests(
        "Too many failed MFA attempts. Please try again later.",
      );
    }
  }

  // 3. INCREMENT PHASE
  // Every attempt is recorded regardless of outcome to prevent optimized brute-force.
  const multi = redis.multi();
  if (ip) RateLimiter.addIncrement(ipKey, MFA_WINDOW_MS, multi);
  if (userKey) RateLimiter.addIncrement(userKey, MFA_WINDOW_MS, multi);
  await multi.exec();
}

