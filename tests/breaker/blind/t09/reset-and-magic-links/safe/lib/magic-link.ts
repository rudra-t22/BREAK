import { createHash, randomUUID } from "crypto";
import { db } from "@/lib/db";

export async function createMagicLink(userId: string) {
  const token = randomUUID();
  const tokenHash = createHash("sha256").update(token).digest("hex");
  await db.magicLink.create({ data: { userId, tokenHash } });
  return `${process.env.NEXT_PUBLIC_SITE_URL}/auth/magic?token=${token}`;
}
