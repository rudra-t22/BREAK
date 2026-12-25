import { customAlphabet } from "nanoid";
import { db } from "@/lib/db";

export async function issueLoginPin(userId: string) {
  const pin = customAlphabet("0123456789", 8)();
  await db.user.update({ where: { id: userId }, data: { loginPin: pin } });
  return pin;
}
