import "dotenv/config";
import { Pool } from "pg";
import { config } from "./src/config/index.js";

const db = new Pool({
  connectionString: config.DATABASE_URL,
});

async function run() {
  try {
    console.log("Clearing user_known_ips table...");
    await db.query("DELETE FROM user_known_ips;");
    console.log("Success! You can now log in again to trigger a 'New Login' alert.");
  } catch (error) {
    console.error("Failed to reset IPs:", error);
  } finally {
    await db.end();
  }
}

run();
