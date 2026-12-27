import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { stripe } from "@/lib/stripe";

type Line = { id: string; quantity: number };

export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { items }: { items: Line[] } = await request.json();
  const { data: products } = await supabase
    .from("products")
    .select("id, price_cents")
    .in("id", items.map((i) => i.id));

  let total = 0;
  for (const item of items) {
    const product = products?.find((p) => p.id === item.id);
    if (!product) return NextResponse.json({ error: "Unknown product" }, { status: 400 });
    const quantity = Math.max(1, Math.trunc(Number(item.quantity) || 1));
    total += product.price_cents * quantity;
  }

  const intent = await stripe.paymentIntents.create({
    amount: total,
    currency: "usd",
    metadata: { userId: user.id },
  });

  return NextResponse.json({ clientSecret: intent.client_secret });
}
