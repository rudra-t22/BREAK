"use server";

import { auth } from "@clerk/nextjs/server";
import { db } from "@/lib/db";

async function assertRights() {
  const { has } = await auth();
  if (!has({ role: "org:admin" })) throw new Error("Not allowed");
}

export async function banUser(id: string) {
  await assertRights();
  await db.user.update({ where: { id }, data: { banned: true } });
}
