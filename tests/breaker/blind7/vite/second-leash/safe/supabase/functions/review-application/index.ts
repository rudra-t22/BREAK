import { createClient } from "jsr:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });

  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const jwt = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";
  const { data: { user } } = await supabase.auth.getUser(jwt);
  if (!user) return json({ error: "Not signed in" }, 401);

  const { data: profile } = await supabase.from("profiles").select("role").eq("id", user.id).single();
  if (profile?.role !== "staff") return json({ error: "Staff only" }, 403);

  const { applicationId, decision } = await req.json();
  if (!["approved", "declined"].includes(decision)) return json({ error: "Bad decision" }, 400);

  const { data: application, error } = await supabase
    .from("applications")
    .update({ status: decision })
    .eq("id", applicationId)
    .select("pet_id")
    .single();
  if (error) return json({ error: "Not found" }, 404);

  if (decision === "approved") {
    await supabase.from("pets").update({ adopted: true }).eq("id", application.pet_id);
  }
  return json({ ok: true });
});
