import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response(null, { headers: cors });
  const service = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const jwt = (request.headers.get("Authorization") ?? "").replace("Bearer ", "");
  const { data: auth } = await service.auth.getUser(jwt);
  if (!auth.user) return new Response("Sign in", { status: 401, headers: cors });

  const { data: member } = await service.from("members").select("organiser").eq("user_id", auth.user.id).single();
  if (!member?.organiser) return new Response("Organisers only", { status: 403, headers: cors });

  const { data: ranked } = await service.from("games").select("id").order("vote_count", { ascending: false }).limit(10);
  await service.from("results").delete().gte("placing", 1);
  await service.from("results").insert((ranked ?? []).map((g, i) => ({ game_id: g.id, placing: i + 1 })));
  return new Response("Published", { headers: cors });
});
