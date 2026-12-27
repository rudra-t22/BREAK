import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const jar = await cookies();
  if (jar.has("trial_code_used")) {
    return NextResponse.json({ error: "You already used a trial code" }, { status: 409 });
  }

  const { code } = await req.json();
  const trial = await prisma.trialCode.findUnique({ where: { code } });
  if (!trial) return NextResponse.json({ error: "Invalid code" }, { status: 404 });

  await prisma.user.update({
    where: { id: session.user.id },
    data: { trialEndsAt: new Date(Date.now() + trial.days * 86_400_000) },
  });
  jar.set("trial_code_used", "1", { maxAge: 31_536_000 });
  return NextResponse.json({ days: trial.days });
}
