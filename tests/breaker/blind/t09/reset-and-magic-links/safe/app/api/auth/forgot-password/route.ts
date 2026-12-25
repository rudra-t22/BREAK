import { randomBytes } from "node:crypto";
import { NextResponse } from "next/server";
import { db } from "@/lib/db";
import { sendEmail } from "@/lib/email";

export async function POST(req: Request) {
  const { email } = await req.json();
  const user = await db.user.findUnique({ where: { email } });

  if (user) {
    const resetToken = randomBytes(32).toString("hex");
    await db.passwordReset.create({
      data: { userId: user.id, token: resetToken, expiresAt: new Date(Date.now() + 3600000) },
    });
    const link = `${process.env.NEXT_PUBLIC_SITE_URL}/reset-password?token=${resetToken}`;
    await sendEmail(email, "Reset your password", `<a href="${link}">Choose a new password</a>`);
  }

  return NextResponse.json({ message: "If that account exists, we sent an email." });
}
