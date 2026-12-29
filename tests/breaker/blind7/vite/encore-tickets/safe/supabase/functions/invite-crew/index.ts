import { serve } from "https://deno.land/std@0.190.0/http/server.ts";
import { corsHeaders, currentUser, reply, service } from "../_shared/util.ts";

// Crew members type this code at the door app to get scanner access
serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  const user = await currentUser(req);
  const { eventId } = await req.json();

  const { data: event } = await service.from("events").select("id, organizer_id").eq("id", eventId).single();
  if (!user || event?.organizer_id !== user.id) return reply({ error: "Not your event" }, 403);

  const bytes = crypto.getRandomValues(new Uint8Array(12));
  const code = "CREW-" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const { error } = await service.from("crew_invites").insert({ code, event_id: event.id });
  if (error) return reply({ error: "Please try again" }, 500);
  return reply({ code });
});
