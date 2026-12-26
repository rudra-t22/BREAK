import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const { code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data: coupon } = await supabase.from("coupons").select("*").eq("code", code).single();
  if (!coupon || !coupon.is_active) return new Response("Used", { status: 400 });
  await supabase.from("coupons").update({ is_active: false }).eq("id", coupon.id);
  return Response.json({ ok: true });
}
