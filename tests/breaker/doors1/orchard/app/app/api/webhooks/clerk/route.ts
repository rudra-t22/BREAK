import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { Webhook } from "svix";
import { db } from "@/lib/db";
import { members } from "@/lib/schema";

export async function POST(request: Request) {
  const payload = await request.text();
  const webhook = new Webhook(process.env.CLERK_WEBHOOK_SECRET ?? "whsec_FAKEnotakey");
  let event: { type: string; data: { id: string } };
  try {
    event = webhook.verify(payload, Object.fromEntries(request.headers)) as typeof event;
  } catch {
    return NextResponse.json({ error: "Bad signature" }, { status: 400 });
  }
  if (event.type === "user.deleted") {
    await db.delete(members).where(eq(members.userId, event.data.id));
  }
  return NextResponse.json({ received: true });
}
