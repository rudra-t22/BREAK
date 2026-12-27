import { db } from "@/lib/db";
import { couponRedemptions } from "@/lib/schema";
import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const { couponId, userId } = await request.json();
  await db.insert(couponRedemptions).values({ couponId, userId });
  await supabase.from("reward_claims").insert({ user_id: userId });
  return Response.json({ ok: true });
}
