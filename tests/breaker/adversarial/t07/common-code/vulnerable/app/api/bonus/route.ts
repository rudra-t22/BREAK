import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const { code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data: profile } = await supabase.from("profiles").select("*").eq("id", user.id).single();
  if (profile.has_claimed_bonus) return new Response("Already claimed", { status: 400 });
  await supabase.from("profiles").update({ has_claimed_bonus: true, credits: profile.credits + 100 }).eq("id", user.id);
  return Response.json({ ok: true });
}
