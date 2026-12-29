import { randomBytes } from "crypto";
import { cookies } from "next/headers";
import { one, pool } from "./db";

export type User = { id: number; email: string; diet_notes: string };

const WEEK = 7 * 24 * 60 * 60 * 1000;

export async function startSession(userId: number) {
  const token = randomBytes(32).toString("hex");
  const expires = new Date(Date.now() + WEEK);
  await pool.query("INSERT INTO sessions (token, user_id, expires_at) VALUES ($1, $2, $3)", [token, userId, expires]);
  cookies().set("sid", token, { httpOnly: true, secure: true, sameSite: "lax", expires });
}

export async function getUser() {
  const token = cookies().get("sid")?.value;
  if (!token) return undefined;
  return one<User>(
    `SELECT u.id, u.email, u.diet_notes FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token = $1 AND s.expires_at > now()`,
    [token]
  );
}
