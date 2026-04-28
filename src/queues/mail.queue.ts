import { Queue } from "bullmq";
import { config } from "../config/index.js";

interface EmailJobPayload {
  to: string;
  token: string;
  type: "verification" | "reset-password" | "security-alert" | "new-login-alert";
  ipAddress?: string;
  time?: string;
}

export const emailQueue = new Queue("email-queue", {
  connection: { url: config.REDIS_URL },
});

export class EmailProducer {
  static async addVerificationEmail(to: string, token: string) {
    await emailQueue.add("send-verification", {
      to,
      token,
      type: "verification",
    });
  }

  static async addPasswordResetEmail(to: string, token: string) {
    await emailQueue.add("send-password-reset", {
      to,
      token,
      type: "reset-password",
    });
  }

  static async addSecurityAlertEmail(to: string) {
    await emailQueue.add("send-security-alert", {
      to,
      token: "", // No token needed for generic alert
      type: "security-alert",
    });
  }

  static async addNewLoginAlertEmail(to: string, ipAddress: string, time: string) {
    await emailQueue.add("send-new-login-alert", {
      to,
      token: "",
      ipAddress,
      time,
      type: "new-login-alert",
    });
  }
}
