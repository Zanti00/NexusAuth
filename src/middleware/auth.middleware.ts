import { FastifyRequest, FastifyReply } from "fastify";
import { JwtUtils, JwtPayload } from "../utils/jwt.js";
import { AppError } from "../utils/errors.js";
import { redis } from "../db/redis.js";
import crypto from "node:crypto";

export async function authMiddleware(
  req: FastifyRequest,
  reply: FastifyReply
) {
  let token: string | undefined;

  // 1. Try to extract from Authorization Header
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    token = authHeader.split(" ")[1];
  }

  // 2. Fallback: Try to extract from HttpOnly cookie
  if (!token) {
    token = req.cookies.access_token;
  }

  if (!token) {
    throw AppError.unauthorized("Missing or invalid authentication token");
  }

  try {
    // 1. Check Redis blocklist explicitly for proactive revocation (e.g. from logout)
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const isRevoked = await redis.get(`bl:${tokenHash}`);
    if (isRevoked) {
      throw AppError.unauthorized("Token has been revoked");
    }

    // 2. Perform stateless cryptographic verification
    const payload = await JwtUtils.verifyAccessToken(token);

    // 3. Attach payload explicitly into Fastify
    (req as any).user = payload;
  } catch (err: any) {
    if (err instanceof AppError) throw err;
    throw AppError.unauthorized("Invalid or expired token");
  }
}

// Ensure the Fastify namespace inherently adopts the new standard types for standard compilation
declare module "fastify" {
  interface FastifyRequest {
    user?: JwtPayload;
  }
}
