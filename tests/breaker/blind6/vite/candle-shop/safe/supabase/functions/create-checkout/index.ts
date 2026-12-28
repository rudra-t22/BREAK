import Stripe from "https://esm.sh/stripe@16.12.0";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const token = req.headers.get("Authorization")?.replace("Bearer ", "");
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return new Response("Unauthorized", { status: 401, headers: cors });

  const { items } = await req.json();
  if (!items.every((i: any) => Number.isInteger(i.quantity) && i.quantity > 0)) {
    return new Response("Bad quantity", { status: 400, headers: cors });
  }

  const { data: order } = await admin
    .from("orders")
    .insert({ user_id: user.id, items: items.map((i: any) => ({ id: i.id, quantity: i.quantity })) })
    .select()
    .single();

  const { data: products } = await admin
    .from("products")
    .select("id, name, price")
    .in("id", items.map((i: any) => i.id));

  const origin = Deno.env.get("SITE_URL")!;
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: items.map((item: any) => {
      const product = products!.find((p) => p.id === item.id)!;
      return {
        price_data: {
          currency: "usd",
          product_data: { name: product.name },
          unit_amount: Math.round(product.price * 100),
        },
        quantity: item.quantity,
      };
    }),
    success_url: `${origin}/payment-success?session_id={CHECKOUT_SESSION_ID}&order_id=${order.id}`,
    cancel_url: origin,
    metadata: { order_id: order.id },
  });

  return new Response(JSON.stringify({ url: session.url }), {
    headers: { ...cors, "Content-Type": "application/json" },
  });
});
