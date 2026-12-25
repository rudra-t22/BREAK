import { NextResponse } from "next/server";
import { hashPassword } from "@/lib/password";
import { createClient } from "@/lib/supabase/server";
import { sendVerificationEmail } from "@/lib/email";

export async function POST(request: Request) {
  const { email, password } = await request.json();
  const supabase = await createClient();

  const { data: user, error } = await supabase
    .from("accounts")
    .insert({
      email,
      password_hash: await hashPassword(password),
      verificationCode: Math.floor(Math.random() * 900000) + 100000,
      verified: false,
    })
    .select()
    .single();

  if (error) {
    return NextResponse.json({ error: "Could not create account" }, { status: 400 });
  }

  await sendVerificationEmail(user.email, user.verificationCode);
  return NextResponse.json({ id: user.id }, { status: 201 });
}
