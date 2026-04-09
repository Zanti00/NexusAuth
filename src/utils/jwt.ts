import { SignJWT, importPKCS8, importSPKI, jwtVerify, exportJWK } from "jose";
import { readFileSync } from "node:fs";
import { config } from "../config/index.js";

// Read and cache keys on boot
const rawPrivateKey = readFileSync(config.JWT_PRIVATE_KEY_PATH, "utf8");
const rawPublicKey = readFileSync(config.JWT_PUBLIC_KEY_PATH, "utf8");

// We prepare the PKCS8 / SPKI shapes asynchronously but can securely start them
let privateKeyPromise = importPKCS8(rawPrivateKey, "RS256");
let publicKeyPromise = importSPKI(rawPublicKey, "RS256");

export interface JwtPayload {
  userId: string;
  roles: string[];
  permissions: string[];
  mfaPassed: boolean;
  isVerified: boolean;
  jti?: string;
}

export const JwtUtils = {
  /**
   * Signs a stateless JWT asynchronously enforcing RS256 algorithm and 15m expiration.
   */
  async signAccessToken(payload: JwtPayload): Promise<string> {
    const key = await privateKeyPromise;
    const expires = Math.floor(Date.now() / 1000) + config.JWT_ACCESS_TOKEN_TTL;

    // Use a unique UUID for each token if provided via jti
    const token = await new SignJWT({ ...payload })
      .setProtectedHeader({ alg: "RS256", kid: "nexus-auth-key-1" })
      .setIssuedAt()
      .setExpirationTime(expires)
      .sign(key);

    return token;
  },

  /**
   * Verifies the provided token extracting the internal payload shapes.
   * Throws errors naturally consumed downstream if invalid or expired.
   */
  async verifyAccessToken(token: string): Promise<JwtPayload> {
    const key = await publicKeyPromise;
    const { payload } = await jwtVerify(token, key, {
      algorithms: ["RS256"],
    });
    return payload as unknown as JwtPayload;
  },

  /**
   * Translates the SPKI generated node PKI key into standard JWKS representations for web consumers.
   */
  async getJWKS() {
    const key = await publicKeyPromise;
    const jwk = await exportJWK(key);
    return {
      keys: [
        {
          ...jwk,
          kid: "nexus-auth-key-1",
          use: "sig",
          alg: "RS256",
        },
      ],
    };
  },
};
