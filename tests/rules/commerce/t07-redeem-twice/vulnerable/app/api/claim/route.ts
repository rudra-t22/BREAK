import { prisma } from "@/lib/prisma";
import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const { code, userId, uses } = await request.json();
  await supabase.from("coupons").update({ is_active: false }).eq("code", code);
  await supabase.from("promo_codes").update({ current_uses: uses + 1 }).eq("code", code);
  await supabase.from("gift_codes").update({ used: true }).eq("code", code);
  await supabase.from("profiles").update({ has_claimed_bonus: true }).eq("id", userId);
  await prisma.$transaction(async (tx) => {
    const voucher = await tx.voucher.findUnique({ where: { code } });
    if (voucher.usedAt) throw new Error("used");
    await tx.voucher.update({ where: { code }, data: { usedAt: new Date() } });
  });
  return Response.json({ ok: true });
}
