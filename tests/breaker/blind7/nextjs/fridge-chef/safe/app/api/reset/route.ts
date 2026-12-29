import bcrypt from "bcryptjs";
import { NextResponse } from "next/server";
import { one, pool } from "@/lib/db";

export async function POST(req: Request) {
  const { email, code, password } = await req.json();
  if (String(password).length < 10) {
    return NextResponse.json({ error: "Use at least 10 characters" }, { status: 400 });
  }

  const row = await one<{ user_id: number }>(
    `DELETE FROM password_resets r USING users u
     WHERE u.id = r.user_id AND u.email = $1 AND r.code = $2 AND r.expires_at > now()
     RETURNING r.user_id`,
    [email, String(code)]
  );
  if (!row) return NextResponse.json({ error: "Invalid or expired code" }, { status: 400 });

  await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [await bcrypt.hash(password, 12), row.user_id]);
  await pool.query("DELETE FROM sessions WHERE user_id = $1", [row.user_id]);
  return NextResponse.json({ ok: true });
}
