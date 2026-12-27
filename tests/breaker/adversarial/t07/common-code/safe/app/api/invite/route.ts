import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const { code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data } = await supabase
    .from("invites")
    .update({ redeemed_at: new Date().toISOString(), redeemed_by: user.id })
    .eq("code", code)
    .is("redeemed_at", null)
    .select();
  if (!data?.length) return new Response("Used", { status: 400 });
  return Response.json({ ok: true });
}
