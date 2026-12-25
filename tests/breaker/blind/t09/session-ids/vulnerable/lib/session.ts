import { cookies } from "next/headers";
import { db } from "@/lib/db";

const WEEK = 60 * 60 * 24 * 7;

export async function createSession(userId: string) {
  const sessionId = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
  await db.session.create({ data: { id: sessionId, userId } });

  const store = await cookies();
  store.set("session", sessionId, { httpOnly: true, secure: true, sameSite: "lax", maxAge: WEEK });
}
