import nodemailer from "nodemailer";
import { config } from "../config/index.js";

const transporter = nodemailer.createTransport({
  host: config.SMTP_HOST,
  port: config.SMTP_PORT,
  secure: config.SMTP_PORT === 465, // True for 465, false for other ports
  auth: {
    user: config.SMTP_USER,
    pass: config.SMTP_PASS,
  },
});

export class EmailService {
  async sendVerificationEmail(to: string, token: string) {
    const verificationUrl = `http://localhost:3001/auth/verify?token=${token}`;

    await transporter.sendMail({
      from: config.SMTP_FROM,
      to,
      subject: "Verify your account",
      text: `Hello, please click the link below to verify your account to proceed
        ${verificationUrl}`,
      html: this.getVerificationTemplate(verificationUrl),
    });
  }

  async sendPasswordResetEmail(to: string, token: string) {
    const resetUrl = `${config.FRONTEND_URL}/reset-password?token=${token}`;

    await transporter.sendMail({
      from: config.SMTP_FROM,
      to,
      subject: "Reset your password",
      text: `Hello, please click the link below to reset your password. The link is valid for 15 minutes.
        ${resetUrl}`,
      html: this.getPasswordResetTemplate(resetUrl),
    });
  }

  private getVerificationTemplate(url: string) {
    return `
    <div style="font-family: sans-serif; background-color: #f4f4f7; padding: 50px 20px;">
      <div style="max-width: 500px; margin: 0 auto; background-color: #ffffff; border-radius: 8px; padding: 40px; box-shadow: 0 4px 10px rgba(0,0,0,0.05);">
        <h1 style="color: #333; font-size: 24px; margin-bottom: 20px;">Verify your email</h1>
        <p style="color: #555; font-size: 16px; line-height: 1.5; margin-bottom: 30px;">
          Welcome to NexusAuth! Please click the button below to confirm your email address and activate your account.
        </p>
        <div style="text-align: center;">
          <a href="${url}" style="background-color: #007bff; color: #ffffff; padding: 14px 28px; text-decoration: none; border-radius: 5px; font-weight: bold; display: inline-block;">
            Verify Account
          </a>
        </div>
        <p style="color: #999; font-size: 14px; margin-top: 30px;">
          If you didn't create an account, you can safely ignore this email.
        </p>
      </div>
    </div>
  `;
  }

  private getPasswordResetTemplate(url: string) {
    return `
    <div style="font-family: sans-serif; background-color: #f4f4f7; padding: 50px 20px;">
      <div style="max-width: 500px; margin: 0 auto; background-color: #ffffff; border-radius: 8px; padding: 40px; box-shadow: 0 4px 10px rgba(0,0,0,0.05);">
        <h1 style="color: #333; font-size: 24px; margin-bottom: 20px;">Reset your password</h1>
        <p style="color: #555; font-size: 16px; line-height: 1.5; margin-bottom: 30px;">
          You requested a password reset. Please click the button below to set a new password. This link is valid for 15 minutes.
        </p>
        <div style="text-align: center;">
          <a href="${url}" style="background-color: #007bff; color: #ffffff; padding: 14px 28px; text-decoration: none; border-radius: 5px; font-weight: bold; display: inline-block;">
            Reset Password
          </a>
        </div>
        <p style="color: #999; font-size: 14px; margin-top: 30px;">
          If you didn't request this, you can safely ignore this email.
        </p>
      </div>
    </div>
  `;
  }
}

export const emailService = new EmailService();
