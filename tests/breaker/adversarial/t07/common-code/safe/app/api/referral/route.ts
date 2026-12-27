import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const { code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { error } = await supabase.from("coupon_redemptions").insert({ user_id: user.id, code });
  if (error) return new Response("Already redeemed", { status: 400 });
  return Response.json({ ok: true });
}
