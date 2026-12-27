"use server";

import { prisma } from "@/lib/prisma";
import { requireUserId } from "@/lib/session";

export async function acceptInvite(token: string) {
  const userId = await requireUserId();
  const invite = await prisma.invite.findUnique({ where: { token } });
  if (!invite || invite.usedAt) return { error: "Invite is no longer valid" };

  await prisma.user.update({ where: { id: userId }, data: { teamId: invite.teamId } });
  await prisma.invite.update({
    where: { token },
    data: { usedAt: new Date(), usedBy: userId },
  });
  return { success: true };
}
