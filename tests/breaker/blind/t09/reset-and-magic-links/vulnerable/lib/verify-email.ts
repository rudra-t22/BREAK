import { db } from "@/lib/db";

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";

function makeToken(size: number) {
  const chars: string[] = [];
  while (chars.length < size) {
    chars.push(ALPHABET.charAt(Math.floor(Math.random() * ALPHABET.length)));
  }
  return chars.join("");
}

export async function createEmailVerification(userId: string) {
  const token = makeToken(32);
  await db.emailVerification.create({ data: { userId, token } });
  return token;
}
