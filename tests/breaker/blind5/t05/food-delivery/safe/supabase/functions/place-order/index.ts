import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";
import { corsHeaders } from "../_shared/cors.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });

  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: req.headers.get("Authorization")! } },
  });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401, headers: corsHeaders });

  const { restaurantId, items } = await req.json();
  const { data: menu } = await supabase.from("menu_items").select("id, price").eq("restaurant_id", restaurantId);
  const prices = new Map(menu!.map((m) => [m.id, m.price]));

  for (const i of items) {
    if (!prices.has(i.id) || !Number.isInteger(i.qty) || i.qty < 1) {
      return new Response("Bad item", { status: 400, headers: corsHeaders });
    }
  }
  const subtotal = items.reduce((sum: number, i: any) => sum + prices.get(i.id)! * i.qty, 0);
  const deliveryFee = subtotal > 30 ? 0 : 3.5;

  const { data } = await supabase.from("orders").insert({ customer_id: user.id, total: subtotal + deliveryFee }).select().single();
  return Response.json(data, { headers: corsHeaders });
});
