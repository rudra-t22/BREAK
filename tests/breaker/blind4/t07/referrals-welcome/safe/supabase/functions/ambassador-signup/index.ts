import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (req) => {
  const jwt = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";
  const { data: { user } } = await admin.auth.getUser(jwt);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { ambassadorCode } = await req.json();
  const { data: ambassador } = await admin
    .from("ambassadors")
    .select("id")
    .eq("code", ambassadorCode)
    .single();
  if (!ambassador || ambassador.id === user.id) return new Response("Bad code", { status: 400 });

  const { error } = await admin
    .from("ambassador_signups")
    .insert({ ambassador_id: ambassador.id, member_id: user.id });
  if (error) return new Response("Already referred", { status: 409 });
  await admin.rpc("add_credits", { uid: ambassador.id, amount: 100 });

  return new Response(JSON.stringify({ ok: true }));
});
