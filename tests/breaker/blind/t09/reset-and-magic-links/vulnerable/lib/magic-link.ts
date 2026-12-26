import { createHash } from "crypto";
import { db } from "@/lib/db";

export async function createMagicLink(userId: string) {
  const token = createHash("sha256").update(`${userId}${Math.random()}`).digest("hex");
  await db.magicLink.create({ data: { userId, token } });
  return `${process.env.NEXT_PUBLIC_SITE_URL}/auth/magic?token=${token}`;
}
