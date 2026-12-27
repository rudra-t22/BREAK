import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { accounts } from "@/db/schema";
import { requireUser } from "@/lib/auth";
import { stripe } from "@/lib/stripe";

const Body = z.object({ sessionId: z.string().startsWith("cs_") });

export async function POST(req: Request) {
  const user = await requireUser();
  const parsed = Body.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json({ error: "Bad request" }, { status: 400 });

  const session = await stripe.checkout.sessions.retrieve(parsed.data.sessionId, { expand: ["subscription"] });
  const subscription = session.subscription;
  if (session.client_reference_id !== user.id || typeof subscription !== "object" || subscription?.status !== "active") {
    return NextResponse.json({ error: "No active subscription" }, { status: 402 });
  }

  await db
    .update(accounts)
    .set({ plan: subscription.items.data[0].price.lookup_key ?? "team", upgradedAt: new Date() })
    .where(eq(accounts.id, user.id));

  return NextResponse.json({ success: true });
}
