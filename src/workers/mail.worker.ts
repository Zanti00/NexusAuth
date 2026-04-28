import { Redis } from "ioredis";
import { config } from "../config/index.js";
import { Worker, Job } from 'bullmq';
import { emailService } from '../services/email.service.js';

const connection = new Redis(config.REDIS_URL, {
    maxRetriesPerRequest: null,
});

const worker = new Worker("email-queue", async (job: Job) => {
    if (job.data.type === 'verification') {
        const { to, token } = job.data;
        await emailService.sendVerificationEmail(to, token);
    } else if (job.data.type === 'reset-password') {
        const { to, token } = job.data;
        await emailService.sendPasswordResetEmail(to, token);
    } else if (job.data.type === 'security-alert') {
        const { to } = job.data;
        await emailService.sendSecurityAlertEmail(to);
    } else if (job.data.type === 'new-login-alert') {
        const { to, ipAddress, time } = job.data;
        if (ipAddress && time) {
            await emailService.sendNewLoginAlertEmail(to, ipAddress, time);
        }
    }
}, {
    connection,
    concurrency: 5
});

worker.on('failed', (job, err) => {
    console.error(`[Worker Email] Job ${job?.id} failed: ${err.message}`);
});
