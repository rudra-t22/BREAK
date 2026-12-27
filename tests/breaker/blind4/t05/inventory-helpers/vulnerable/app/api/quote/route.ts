import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { lineTotal } from "@/lib/inventory";
import { stripe } from "@/lib/stripe";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const body = await request.json();
  const boxes = await lineTotal(body.boxId, body.boxCount);
  const amount = boxes + 499;

  const intent = await stripe.paymentIntents.create({ amount, currency: "gbp", metadata: { userId: user.id } });
  return NextResponse.json({ clientSecret: intent.client_secret });
}
