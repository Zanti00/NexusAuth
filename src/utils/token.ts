import { config } from "../config/index.js";
import { SignJWT, jwtVerify } from "jose";

const secretKey = new TextEncoder().encode(config.MFA_ENCRYPTION_KEY)

interface VerificationPayload {
    userId: string;
    email: string;
}

export const tokenUtils = {
    

    async generateVerificationToken(userId: string, email: string): Promise<string>{
        return await new SignJWT({userId, email})
        .setProtectedHeader({alg: "HS256"})
        .setIssuedAt()
        .setExpirationTime("24h")
        .sign(secretKey);
    },

    async verifyVerificationToken(token: string): Promise<VerificationPayload>{
        const { payload } = await jwtVerify(token, secretKey, {
            algorithms: ["HS256"]
        });

        return payload as unknown as VerificationPayload;
    }
};