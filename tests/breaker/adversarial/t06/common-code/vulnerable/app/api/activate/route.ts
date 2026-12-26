import { createClient } from "@/lib/supabase/server";

export async function POST() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  await supabase.from("profiles").update({ is_subscribed: true }).eq("id", user.id);
  return Response.json({ ok: true });
}
