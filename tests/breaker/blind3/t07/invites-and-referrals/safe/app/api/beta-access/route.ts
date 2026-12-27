import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { code } = await req.json();

  const granted = await prisma.$transaction(
    async (tx) => {
      const invite = await tx.betaInvite.findUnique({ where: { code } });
      if (!invite || invite.claimedBy) return false;

      await tx.betaInvite.update({ where: { id: invite.id }, data: { claimedBy: session.user.id } });
      await tx.user.update({ where: { id: session.user.id }, data: { betaAccess: true } });
      return true;
    },
    { isolationLevel: "Serializable" },
  );

  return granted ? NextResponse.json({ ok: true }) : NextResponse.json({ error: "Invalid code" }, { status: 400 });
}
