"use server";

import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function acceptInvite(code: string) {
  const session = await auth();
  if (!session) redirect(`/login?next=/join/${encodeURIComponent(code)}`);

  const invite = await prisma.$transaction(async (tx) => {
    const { count } = await tx.invite.updateMany({
      where: { code, usedAt: null, expiresAt: { gt: new Date() } },
      data: { usedAt: new Date(), usedById: session.user.id },
    });
    if (count !== 1) throw new Error("This invite was already used");

    const claimed = await tx.invite.findUniqueOrThrow({ where: { code } });
    await tx.workspaceMember.create({
      data: { workspaceId: claimed.workspaceId, userId: session.user.id },
    });
    return claimed;
  });
  redirect(`/w/${invite.workspaceId}`);
}
