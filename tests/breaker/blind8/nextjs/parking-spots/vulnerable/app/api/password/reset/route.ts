import { createHash } from "node:crypto";
import bcrypt from "bcryptjs";
import { one, pool } from "@/lib/db";

export async function POST(req: Request) {
  const { email, code, password } = await req.json();
  if (typeof password !== "string" || password.length < 10) {
    return Response.json({ error: "Use at least 10 characters" }, { status: 400 });
  }
  const hash = createHash("sha256").update(String(code)).digest("hex");
  const match = await one(
    `DELETE FROM reset_codes r USING drivers d
     WHERE r.driver_id = d.id AND d.email = $1 AND r.code_hash = $2 AND r.expires_at > now()
     RETURNING d.id`,
    [String(email).toLowerCase(), hash],
  );
  if (!match) return Response.json({ error: "This code does not work" }, { status: 400 });

  await pool.query("UPDATE drivers SET password_hash = $1 WHERE id = $2", [await bcrypt.hash(password, 12), match.id]);
  await pool.query("DELETE FROM sessions WHERE driver_id = $1", [match.id]);
  return Response.json({ ok: true });
}
