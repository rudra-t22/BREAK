import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new NextResponse("Unauthorized", { status: 401 });

  const { sessionId } = await req.json();
  const session = await stripe.checkout.sessions.retrieve(sessionId, { expand: ["subscription"] });
  const subscription = session.subscription as { status: string } | null;
  if (
    session.payment_status !== "paid" ||
    session.metadata?.userId !== user.id ||
    subscription?.status !== "active"
  ) {
    return new NextResponse("Payment required", { status: 402 });
  }

  const updated = await prisma.user.update({
    where: { id: user.id },
    data: {
      tier: session.metadata.tier === "ENTERPRISE" ? "ENTERPRISE" : "PRO",
      checkoutSessionId: session.id,
      subscribedAt: new Date(),
    },
    select: { tier: true },
  });

  return NextResponse.json(updated);
}
