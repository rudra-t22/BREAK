"use server";

import { prisma } from "@/lib/prisma";
import { requireAdmin, requireUser } from "@/lib/auth";

export type Result = { ok: boolean };

export async function banUser(id: string) {
  await requireUser();
  await prisma.user.update({ where: { id }, data: { banned: true } });
}

export async function makeAdmin(id: string): Promise<{ ok: boolean }> {
  await prisma.user.update({ where: { id }, data: { role: "admin" } });
  return { ok: true };
}

export async function removeUser(id: string) {
  await requireAdmin();
  await prisma.user.delete({ where: { id } });
}
