import { NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { db } from "@/db";
import { cartItems } from "@/db/schema";

const Body = z.object({ posterId: z.number().int(), copies: z.number().int().min(1).max(25) });

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Sign in first" }, { status: 401 });

  const parsed = Body.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json({ error: "Invalid item" }, { status: 400 });
  const { posterId, copies } = parsed.data;

  await db.insert(cartItems).values({ userId: session.userId, posterId, copies })
    .onConflictDoUpdate({ target: [cartItems.userId, cartItems.posterId], set: { copies } });

  return NextResponse.json({ ok: true });
}
