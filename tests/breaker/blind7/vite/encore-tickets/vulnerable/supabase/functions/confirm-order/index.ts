import { serve } from "https://deno.land/std@0.190.0/http/server.ts";
import { corsHeaders, currentUser, reply, service } from "../_shared/util.ts";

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

  await service.from("ticket_orders").update({ status: "paid" }).eq("id", order.id);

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
