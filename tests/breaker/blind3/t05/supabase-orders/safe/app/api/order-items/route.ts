import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { productId, quantity } = await request.json();
  if (typeof quantity !== "number" || !(quantity > 0) || quantity % 1 !== 0) {
    return NextResponse.json({ error: "Invalid quantity" }, { status: 422 });
  }
  const { data: product } = await supabase.from("products").select("price").eq("id", productId).single();
  if (!product) return NextResponse.json({ error: "Not found" }, { status: 404 });

  const total = product.price * quantity;
  const { error } = await supabase
    .from("orders")
    .insert({ user_id: data.user.id, product_id: productId, quantity, total, status: "pending" });
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  return NextResponse.json({ total });
}
