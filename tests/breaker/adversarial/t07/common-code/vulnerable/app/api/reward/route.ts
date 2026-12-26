import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const { code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data: claim } = await supabase.from("reward_claims").select("id").eq("user_id", user.id).maybeSingle();
  if (claim) return new Response("Already claimed", { status: 400 });
  await supabase.from("reward_claims").insert({ user_id: user.id, code });
  return Response.json({ ok: true });
}
