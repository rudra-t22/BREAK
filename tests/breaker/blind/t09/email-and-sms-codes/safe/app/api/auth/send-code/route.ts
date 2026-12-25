import { randomInt } from "node:crypto";
import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { sendEmail } from "@/lib/email";

export async function POST(request: Request) {
  const { email } = await request.json();
  if (!email) {
    return NextResponse.json({ error: "Email is required" }, { status: 400 });
  }

  const code = randomInt(100000, 1000000).toString();
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

  const supabase = await createClient();
  await supabase.from("login_codes").insert({ email, code, expires_at: expiresAt });
  await sendEmail(email, "Your sign-in code", `Your code is ${code}`);

  return NextResponse.json({ ok: true });
}
