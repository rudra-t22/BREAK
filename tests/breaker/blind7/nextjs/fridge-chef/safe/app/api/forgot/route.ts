import { randomBytes } from "crypto";
import { NextResponse } from "next/server";
import { Resend } from "resend";
import { one, pool } from "@/lib/db";

const resend = new Resend(process.env.RESEND_API_KEY);

export async function POST(req: Request) {
  const { email } = await req.json();
  const user = await one<{ id: number }>("SELECT id FROM users WHERE email = $1", [email]);

  if (user) {
    const code = randomBytes(24).toString("base64url");
    await pool.query(
      `INSERT INTO password_resets (user_id, code, expires_at) VALUES ($1, $2, now() + interval '1 hour')
       ON CONFLICT (user_id) DO UPDATE SET code = $2, expires_at = now() + interval '1 hour'`,
      [user.id, code]
    );
    await resend.emails.send({
      from: "Fridge Chef <hello@fridgechef-demo.example>",
      to: email,
      subject: "Your reset code",
      text: `Paste this code on the reset page: ${code}. It works for one hour.`,
    });
  }
  return NextResponse.json({ message: "If that address exists, we sent a code." });
}
