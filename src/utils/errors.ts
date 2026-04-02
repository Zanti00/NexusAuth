export class AppError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly message: string,
    public readonly code: string = "INTERNAL_ERROR",
    public readonly details?: any
  ) {
    super(message);
    this.name = "AppError";
    Error.captureStackTrace(this, this.constructor);
  }

  static badRequest(message: string, code = "BAD_REQUEST", details?: any) {
    return new AppError(400, message, code, details);
  }

  static unauthorized(message: string, code = "UNAUTHORIZED") {
    return new AppError(401, message, code);
  }

  static notFound(message: string, code = "NOT_FOUND") {
    return new AppError(404, message, code);
  }

  static forbidden(message: string, code = "FORBIDDEN") {
    return new AppError(403, message, code);
  }

  static conflict(message: string, code = "CONFLICT") {
    return new AppError(409, message, code);
  }

  static tooManyRequests(message: string, code = "RATE_LIMIT_EXCEEDED") {
    return new AppError(429, message, code);
  }

  static internal(message: string, code = "INTERNAL_ERROR") {
    return new AppError(500, message, code);
  }
}
