import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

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

  const { code } = await req.json();
  const { data: gift } = await admin.from("gift_codes").select("*").eq("code", code).maybeSingle();
  if (!gift || gift.redeemed_by) {
    return new Response("Invalid code", { status: 400, headers: cors });
  }

  const { data: claimed } = await admin
    .from("gift_codes")
    .update({ redeemed_by: user.id })
    .eq("id", gift.id)
    .is("redeemed_by", null)
    .select("id");
  if (!claimed?.length) return new Response("Invalid code", { status: 400, headers: cors });

  await admin.rpc("add_credits", { member: user.id, amount: gift.credits });

  return Response.json({ credits: gift.credits }, { headers: cors });
});
