import { randomUUID } from "node:crypto";
import { cookies } from "next/headers";
import { db, first } from "./db";

export async function logIn(memberId) {
  const token = randomUUID();
  await db.execute({ sql: "INSERT INTO logins (token, member_id) VALUES (?, ?)", args: [token, memberId] });
  (await cookies()).set("trail_login", token, { httpOnly: true, secure: true, sameSite: "lax", maxAge: 60 * 60 * 24 * 14 });
}

export async function getMember() {
  const token = (await cookies()).get("trail_login")?.value;
  if (!token) return null;
  const member = await first(
    "SELECT m.id, m.email, m.nickname, m.region, m.role FROM logins l JOIN members m ON m.id = l.member_id WHERE l.token = ?",
    [token]
  );
  return member ?? null;
}
