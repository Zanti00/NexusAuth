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

  async sendSecurityAlertEmail(to: string) {
    await transporter.sendMail({
      from: config.SMTP_FROM,
      to,
      subject: "Security Alert: Multiple password reset attempts",
      text: `Hello, we noticed multiple password reset attempts for your account. To protect your security, we have temporarily limited further requests. If this was you, please wait a while before trying again. If this wasn't you, no action is needed as your account remains secure.`,
      html: this.getSecurityAlertTemplate(),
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

  private getSecurityAlertTemplate() {
    return `
    <div style="font-family: sans-serif; background-color: #f4f4f7; padding: 50px 20px;">
      <div style="max-width: 500px; margin: 0 auto; background-color: #ffffff; border-radius: 8px; padding: 40px; box-shadow: 0 4px 10px rgba(0,0,0,0.05); border-top: 4px solid #dc3545;">
        <h1 style="color: #d93025; font-size: 24px; margin-bottom: 20px;">Security Alert</h1>
        <p style="color: #333; font-weight: bold; font-size: 16px; margin-bottom: 15px;">
          Multiple password reset attempts detected.
        </p>
        <p style="color: #555; font-size: 16px; line-height: 1.5; margin-bottom: 25px;">
          We noticed several attempts to reset the password for your account in a short period. To keep your account safe, we have temporarily blocked further reset requests for your email address.
        </p>
        <div style="background-color: #fff3f3; border-left: 4px solid #d93025; padding: 15px; margin-bottom: 25px;">
          <p style="color: #721c24; font-size: 14px; margin: 0;">
            <strong>If this was you:</strong> Please wait at least one hour before attempting another password reset.
          </p>
          <p style="color: #721c24; font-size: 14px; margin: 10px 0 0 0;">
            <strong>If this wasn't you:</strong> You don't need to do anything. Your account remains secure, and we've already blocked the suspicious activity.
          </p>
        </div>
        <p style="color: #999; font-size: 14px;">
          This is an automated security notification.
        </p>
      </div>
    </div>
  `;
  }

  async sendNewLoginAlertEmail(to: string, ipAddress: string, time: string) {
    const settingsUrl = `${config.FRONTEND_URL}/documents#settings/security`;

    await transporter.sendMail({
      from: config.SMTP_FROM,
      to,
      subject: "Security Alert: New login detected",
      text: `We noticed a new login from IP Address ${ipAddress} at ${time}. If this was you, you can safely ignore this email. If you did not authorize this login, please click the link below to change your password and log out all devices: ${settingsUrl}`,
      html: this.getNewLoginAlertTemplate(ipAddress, time, settingsUrl),
    });
  }

  private getNewLoginAlertTemplate(ipAddress: string, time: string, url: string) {
    return `
    <div style="font-family: sans-serif; background-color: #f4f4f7; padding: 50px 20px;">
      <div style="max-width: 500px; margin: 0 auto; background-color: #ffffff; border-radius: 8px; padding: 40px; box-shadow: 0 4px 10px rgba(0,0,0,0.05); border-top: 4px solid #f0ad4e;">
        <h1 style="color: #e0a800; font-size: 24px; margin-bottom: 20px;">New Login Detected</h1>
        <p style="color: #555; font-size: 16px; line-height: 1.5; margin-bottom: 20px;">
          We noticed a successful login to your account from an unrecognized IP address.
        </p>
        <ul style="background-color: #fdfdfd; border: 1px solid #eee; padding: 15px 15px 15px 35px; margin-bottom: 25px; color: #333;">
          <li><strong>IP Address:</strong> ${ipAddress}</li>
          <li><strong>Time:</strong> ${time}</li>
        </ul>
        <p style="color: #555; font-size: 16px; line-height: 1.5; margin-bottom: 25px;">
          If this was you, you can safely ignore this email.
        </p>
        <p style="color: #555; font-size: 16px; line-height: 1.5; margin-bottom: 30px;">
          <strong>If this wasn't you</strong>, please secure your account immediately by changing your password and logging out of all devices.
        </p>
        <div style="text-align: center;">
          <a href="${url}" style="background-color: #dc3545; color: #ffffff; padding: 14px 28px; text-decoration: none; border-radius: 5px; font-weight: bold; display: inline-block;">
            Secure My Account
          </a>
        </div>
      </div>
    </div>
  `;
  }
}

export const emailService = new EmailService();
