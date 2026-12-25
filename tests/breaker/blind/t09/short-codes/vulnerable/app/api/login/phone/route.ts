import crypto from "crypto";
import { NextResponse } from "next/server";
import { db } from "@/lib/db";
import { sendSms } from "@/lib/sms";

export async function POST(request: Request) {
  const { phone } = await request.json();
  const otp = crypto.randomInt(0, 10000).toString().padStart(4, "0");
  await db.phoneOtp.create({ data: { phone, otp } });
  await sendSms(phone, `Your code is ${otp}`);
  return NextResponse.json({ ok: true });
}
