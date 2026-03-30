import { Queue } from "bullmq";
import { config } from "../config/index";

interface EmailJobPayload {
    to: string,
    token: string,
    type: 'verification'
}

export const emailQueue = new Queue("email-queue", {
    connection: {url: config.REDIS_URL}
});

export class EmailProducer {
    static async addVerificationEmail(to: string, token: string){
        await emailQueue.add("send-verification", {
            to,
            token,
            type: 'verification'
        });
    }
}