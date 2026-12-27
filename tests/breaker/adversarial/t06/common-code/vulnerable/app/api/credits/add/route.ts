import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const { credits } = await request.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data: profile } = await supabase.from("profiles").select("credits").eq("id", user.id).single();
  await supabase.from("profiles").update({ credits: profile.credits + credits }).eq("id", user.id);
  return Response.json({ ok: true });
}
