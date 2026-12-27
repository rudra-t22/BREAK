import { prisma } from "@/lib/prisma";
import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const { couponId, userId } = await request.json();
  const { error } = await supabase
    .from("coupon_redemptions")
    .insert({ coupon_id: couponId, user_id: userId });
  if (error) return Response.json({ message: "Already used" }, { status: 400 });
  await prisma.referralClaim.create({ data: { userId } });
  return Response.json({ ok: true });
}
