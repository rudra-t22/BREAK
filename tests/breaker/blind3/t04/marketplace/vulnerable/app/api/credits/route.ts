import { NextResponse } from "next/server";
import { stripe } from "@/lib/stripe";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { pack, cost } = await request.json();
  if (!["small", "medium", "large"].includes(pack)) {
    return NextResponse.json({ error: "Unknown pack" }, { status: 400 });
  }

  const intent = await stripe.paymentIntents.create({
    amount: cost,
    currency: "usd",
    metadata: { userId: data.user.id, pack },
  });
  return NextResponse.json({ clientSecret: intent.client_secret });
}
