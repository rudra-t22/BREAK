"use server";

import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function acceptInvite(code: string) {
  const session = await auth();
  if (!session) redirect(`/login?next=/join/${encodeURIComponent(code)}`);

  const invite = await prisma.invite.findUnique({ where: { code } });
  if (!invite) throw new Error("Invalid invite");

  await prisma.workspaceMember.create({
    data: { workspaceId: invite.workspaceId, userId: session.user.id },
  });
  await prisma.invite.update({
    where: { code },
    data: { usedAt: new Date(), usedById: session.user.id },
  });
  redirect(`/w/${invite.workspaceId}`);
}
