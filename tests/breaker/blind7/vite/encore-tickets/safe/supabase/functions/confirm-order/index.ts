import { serve } from "https://deno.land/std@0.190.0/http/server.ts";
import Stripe from "https://esm.sh/stripe@14.21.0";
import { corsHeaders, currentUser, reply, service } from "../_shared/util.ts";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!, { apiVersion: "2023-10-16" });

serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  const user = await currentUser(req);
  if (!user) return reply({ error: "Sign in first" }, 401);

  const { orderId } = await req.json();
  const { data: order } = await service
    .from("ticket_orders")
    .select("*")
    .eq("id", orderId)
    .eq("user_id", user.id)
    .eq("status", "pending")
    .single();
  if (!order) return reply({ error: "Order not found" }, 404);

  if (order.total_cents > 0) {
    if (!order.stripe_session_id) return reply({ error: "Payment not started" }, 402);
    const session = await stripe.checkout.sessions.retrieve(order.stripe_session_id);
    if (session.payment_status !== "paid") return reply({ error: "Payment not received yet" }, 402);
  }

  // only the first request flips the status, a second one gets no row back
  const { data: updated } = await service
    .from("ticket_orders")
    .update({ status: "paid" })
    .eq("id", order.id)
    .eq("status", "pending")
    .select("id");
  if (!updated?.length) return reply({ error: "Order already confirmed" }, 409);

  const { data: ticket } = await service
    .from("tickets")
    .insert({
      order_id: order.id,
      user_id: user.id,
      holder_name: user.user_metadata.full_name,
      holder_email: user.email,
      admits: order.quantity,
    })
    .select("id")
    .single();
  return reply({ ticketId: ticket.id });
});
