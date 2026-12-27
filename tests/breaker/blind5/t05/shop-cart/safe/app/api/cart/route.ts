import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { productId, quantity } = await request.json();
  if (!productId || !Number.isInteger(quantity) || quantity < 1) {
    return NextResponse.json({ error: "Invalid item" }, { status: 400 });
  }

  const { error } = await supabase.from("cart_items").insert({
    user_id: user.id,
    product_id: productId,
    quantity: quantity,
  });
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  return NextResponse.json({ ok: true });
}

export async function PATCH(request: Request) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const body = await request.json();
  const quantity = Math.min(99, Math.max(1, Math.floor(Number(body.quantity) || 1)));
  await supabase.from("cart_items").update({ quantity }).eq("id", body.itemId).eq("user_id", user.id);
  return NextResponse.json({ ok: true });
}
