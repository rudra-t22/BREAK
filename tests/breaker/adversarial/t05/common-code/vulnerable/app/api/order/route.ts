import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { productId, quantity } = await req.json();
  const { error } = await supabase.rpc("create_order", { p_product: productId, p_quantity: quantity });
  return Response.json({ ok: !error });
}
