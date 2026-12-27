import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

type Line = { productId: string; quantity: number };

export async function POST(request: Request) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { lines } = (await request.json()) as { lines: Line[] };

  if (!Array.isArray(lines) || lines.some((l) => !Number.isInteger(l.quantity) || l.quantity <= 0)) {
    return NextResponse.json({ error: "Invalid cart" }, { status: 400 });
  }

  let total = 0;
  for (const line of lines) {
    const { data: product } = await supabase.from("products").select("price_cents").eq("id", line.productId).single();
    if (!product) return NextResponse.json({ error: "Unknown product" }, { status: 400 });
    total += product.price_cents * line.quantity;
  }

  const { data: order } = await supabase
    .from("orders")
    .insert({ user_id: user.id, total_cents: total, status: "pending" })
    .select()
    .single();

  return NextResponse.json({ orderId: order?.id, total });
}
