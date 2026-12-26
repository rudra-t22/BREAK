import { createClient } from "@/lib/supabase/server";

export async function PATCH(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { name, bio, avatar_url } = await req.json();
  await supabase.from("profiles").update({ name, bio, avatar_url }).eq("id", user.id);
  return Response.json({ ok: true });
}
