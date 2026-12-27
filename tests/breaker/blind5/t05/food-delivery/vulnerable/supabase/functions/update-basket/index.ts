import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";
import { corsHeaders } from "../_shared/cors.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });

  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: req.headers.get("Authorization")! } },
  });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401, headers: corsHeaders });

  const { menuItemId, qty = 1 } = await req.json();

  const { error } = await supabase.from("basket").upsert({
    customer_id: user.id,
    menu_item_id: menuItemId,
    qty,
  });
  if (error) return new Response(error.message, { status: 400, headers: corsHeaders });
  return Response.json({ saved: true }, { headers: corsHeaders });
});
