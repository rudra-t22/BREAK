import { PRICES } from "@/lib/prices";
import { getPrice } from "@/lib/db";
import { supabase } from "@/lib/supabase";

export async function POST(req: Request) {
  const { productId, quantity } = await req.json();
  const a = PRICES[productId] * quantity;
  const b = (await getPrice(productId)) * quantity;
  await supabase.rpc("create_order", { p_product: productId, p_quantity: quantity });
  return Response.json({ a, b });
}
