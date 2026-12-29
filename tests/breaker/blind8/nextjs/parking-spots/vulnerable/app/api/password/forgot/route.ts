import { createHash } from "node:crypto";
import { Resend } from "resend";
import { one, pool } from "@/lib/db";

const resend = new Resend(process.env.RESEND_API_KEY);

export async function POST(req: Request) {
  const { email } = await req.json();
  const driver = await one("SELECT id, email FROM drivers WHERE email = $1", [String(email).toLowerCase()]);

  if (driver) {
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const hash = createHash("sha256").update(code).digest("hex");
    await pool.query(
      `INSERT INTO reset_codes (driver_id, code_hash, expires_at) VALUES ($1, $2, now() + interval '30 minutes')
       ON CONFLICT (driver_id) DO UPDATE SET code_hash = $2, expires_at = now() + interval '30 minutes'`,
      [driver.id, hash],
    );
    await resend.emails.send({
      from: "Driveway <hello@driveway-parking.example>",
      to: driver.email,
      subject: "Reset your password",
      text: `Your reset code is ${code}. It works for 30 minutes.`,
    });
  }
  return Response.json({ message: "If we know this address, a code is on its way." });
}
