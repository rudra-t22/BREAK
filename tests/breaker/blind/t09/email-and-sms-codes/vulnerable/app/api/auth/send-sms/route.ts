import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { sendSms } from "@/lib/sms";

export async function POST(request: Request) {
  const { phone } = await request.json();
  const otp = String(Math.floor(Math.random() * 1000000)).padStart(6, "0");

  const supabase = await createClient();
  const { error } = await supabase.from("phone_otps").upsert({ phone, otp });
  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  await sendSms(phone, `${otp} is your verification code`);
  return NextResponse.json({ sent: true });
}
