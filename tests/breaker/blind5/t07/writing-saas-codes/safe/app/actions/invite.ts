"use server";

import { prisma } from "@/lib/prisma";
import { requireUserId } from "@/lib/session";

export async function acceptInvite(token: string) {
  const userId = await requireUserId();

  return prisma.$transaction(async (tx) => {
    const { count } = await tx.invite.updateMany({
      where: { token, usedAt: null },
      data: { usedAt: new Date(), usedBy: userId },
    });
    if (count !== 1) return { error: "Invite is no longer valid" };

    const invite = await tx.invite.findUniqueOrThrow({ where: { token } });
    await tx.user.update({ where: { id: userId }, data: { teamId: invite.teamId } });
    return { success: true };
  });
}
