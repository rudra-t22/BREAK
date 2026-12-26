import { db } from "@/lib/db";

export async function createResetCode(userId: string) {
  const values = new Uint32Array(1);
  crypto.getRandomValues(values);
  const resetCode = String(values[0] % 1000000).padStart(6, "0");
  await db.resetCode.create({ data: { userId, code: resetCode } });
  return resetCode;
}
