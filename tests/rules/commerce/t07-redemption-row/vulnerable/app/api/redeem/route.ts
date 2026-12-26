import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const { couponId, userId } = await request.json();
  const { data: earlier } = await supabase
    .from("coupon_redemptions")
    .select("id")
    .eq("coupon_id", couponId)
    .eq("user_id", userId);
  if (earlier?.length) return Response.json({ message: "Already used" }, { status: 400 });
  await supabase
    .from("coupon_redemptions")
    .insert({ coupon_id: couponId, user_id: userId });
  return Response.json({ ok: true });
}
