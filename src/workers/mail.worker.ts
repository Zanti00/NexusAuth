import IORedis from "ioredis";
import { config } from "../config/index.js";
import { Worker, Job } from 'bullmq';
import { emailService } from '../services/email.service.js';

const connection = new IORedis(config.REDIS_URL, {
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
    }
}, {
    connection,
    concurrency: 5
});

worker.on('failed', (job, err) => {
    console.error(`[Worker Email] Job ${job?.id} failed: ${err.message}`);
});
