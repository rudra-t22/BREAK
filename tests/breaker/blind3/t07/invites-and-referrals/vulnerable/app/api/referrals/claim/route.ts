import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const BONUS = 50;

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { referralCode } = await req.json();
  const referrer = await prisma.user.findUnique({ where: { referralCode } });
  if (!referrer || referrer.id === session.user.id) {
    return NextResponse.json({ error: "Invalid referral code" }, { status: 400 });
  }

  await prisma.user.update({
    where: { id: session.user.id },
    data: { credits: { increment: BONUS }, referredById: referrer.id },
  });
  return NextResponse.json({ bonus: BONUS });
}
