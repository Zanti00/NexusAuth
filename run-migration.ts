import "dotenv/config";
import fs from "fs";
import { Pool } from "pg";
import { config } from "./src/config/index.js";

const db = new Pool({
  connectionString: config.DATABASE_URL,
});

async function run() {
  try {
    const sql = fs.readFileSync("./src/db/migrations/005_user_known_ips.sql", "utf-8");
    await db.query(sql);
    console.log("Migration 005_user_known_ips applied successfully!");
  } catch (error) {
    console.error("Migration failed:", error);
  } finally {
    await db.end();
  }
}

run();
