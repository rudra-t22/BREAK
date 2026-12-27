import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";
import { corsHeaders } from "../_shared/cors.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });

  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: req.headers.get("Authorization")! } },
  });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401, headers: corsHeaders });

  const payload = await req.json();
  const trays = Math.max(1, Math.round(Number(payload.trays) || 1));

  const { data: pack } = await supabase.from("catering_packs").select("id, tray_price").eq("id", payload.packId).single();
  if (!pack) return new Response("Not found", { status: 404, headers: corsHeaders });

  const quote = pack.tray_price * trays;
  await supabase.from("catering_requests").insert({ customer_id: user.id, pack_id: pack.id, quote });
  return Response.json({ quote }, { headers: corsHeaders });
});
