import { supabaseAdmin } from "@/lib/supabase/admin";

export const POST = async (request: Request) => {
  const topic = request.headers.get("x-shopify-topic");
  if (topic !== "orders/paid") return new Response("Ignored", { status: 202 });

  const order = await request.json();
  await supabaseAdmin.from("shipments").insert({
    shopify_order: order.name,
    recipient: order.shipping_address.name,
    address: order.shipping_address.address1,
  });
  return new Response("OK");
};
