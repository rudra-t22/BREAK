import { randomInt } from "node:crypto";
import { NextResponse } from "next/server";
import { db } from "@/lib/db";
import { sendEmail } from "@/lib/email";

export async function POST(request: Request) {
  const { email } = await request.json();
  const loginCode = randomInt(10_000_000, 100_000_000).toString();
  await db.loginCode.create({ data: { email, code: loginCode } });
  await sendEmail(email, "Your login code", `Your 8-digit code: ${loginCode}`);
  return NextResponse.json({ ok: true });
}
