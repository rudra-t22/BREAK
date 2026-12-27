import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response(null, { status: 401 });

  const { error } = await supabaseAdmin.from("beta_credits").insert({ user_id: user.id });
  if (error) return Response.json({ error: "claimed" }, { status: 409 });

  await supabaseAdmin.rpc("add_credits", { uid: user.id, amount: 250 });

  return Response.json({ ok: true });
}
