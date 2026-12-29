import { serve } from "https://deno.land/std@0.190.0/http/server.ts";
import { corsHeaders, currentUser, reply, service } from "../_shared/util.ts";

serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  const user = await currentUser(req);
  if (!user) return reply({ error: "Sign in first" }, 401);

  const { ticketId } = await req.json();
  const { data: ticket } = await service.from("tickets").select("*, ticket_orders(event_id, total_cents)").eq("id", ticketId).eq("user_id", user.id).single();
  if (!ticket) return reply({ error: "Ticket not found" }, 404);
  return reply({ ticket });
});
