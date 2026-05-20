import { Redis } from "ioredis";
import { config } from "../config/index.js";

// Initialize Redis client using the URL from environment configuration
export const redis = new Redis(config.REDIS_URL, {
  maxRetriesPerRequest: null,
  enableReadyCheck: false,
});

redis.on("error", (err: unknown) => {
  console.error("Redis Connection Error:", err);
});
