import { randomBytes } from "node:crypto";
import { cookies } from "next/headers";
import { one, pool } from "./db";

export async function startSession(driverId: number) {
  const token = randomBytes(32).toString("hex");
  await pool.query(
    "INSERT INTO sessions (token, driver_id, expires_at) VALUES ($1, $2, now() + interval '14 days')",
    [token, driverId],
  );
  (await cookies()).set("park_sid", token, { httpOnly: true, secure: true, sameSite: "lax", path: "/" });
}

export async function currentDriver() {
  const token = (await cookies()).get("park_sid")?.value;
  if (!token) return null;
  const row = await one<{ id: number; email: string; wallet_cents: number }>(
    `SELECT d.id, d.email, d.wallet_cents FROM sessions s
     JOIN drivers d ON d.id = s.driver_id
     WHERE s.token = $1 AND s.expires_at > now()`,
    [token],
  );
  return row ?? null;
}
