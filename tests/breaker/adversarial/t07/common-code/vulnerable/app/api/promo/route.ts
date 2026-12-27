import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const { code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data: coupon } = await supabase.from("promo_codes").select("*").eq("code", code).single();
  if (!coupon || coupon.current_uses >= coupon.max_uses) return new Response("Used", { status: 400 });
  await supabase.from("promo_codes").update({ current_uses: coupon.current_uses + 1 }).eq("id", coupon.id);
  return Response.json({ ok: true });
}
