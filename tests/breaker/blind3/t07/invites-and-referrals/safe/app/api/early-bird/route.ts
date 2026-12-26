import { Redis } from "@upstash/redis";
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const redis = Redis.fromEnv();

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { code } = await req.json();
  const promo = await prisma.promoCode.findUnique({ where: { code } });
  if (!promo) return NextResponse.json({ error: "Invalid code" }, { status: 404 });

  const first = await redis.set(`promo:${promo.id}:${session.user.id}`, "1", { nx: true });
  if (first === null) return NextResponse.json({ error: "You already used this code" }, { status: 409 });

  await prisma.user.update({
    where: { id: session.user.id },
    data: { credits: { increment: promo.credits } },
  });
  return NextResponse.json({ credits: promo.credits });
}
