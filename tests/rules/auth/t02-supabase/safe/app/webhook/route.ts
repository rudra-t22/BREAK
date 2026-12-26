import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase-admin";

export async function POST(req: Request) {
  const signature = req.headers.get("stripe-signature")!;
  const event = stripe.webhooks.constructEvent(await req.text(), signature, process.env.WHSEC!);
  const { orderId } = event.data.object.metadata;
  await supabaseAdmin.from("orders").update({ paid: true }).eq("id", orderId);
  return new Response("ok");
}
