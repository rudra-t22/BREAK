import { prisma } from "@/lib/prisma";
import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const { code } = await request.json();
  await supabase
    .from("coupons")
    .update({ used: true, used_at: new Date().toISOString() })
    .eq("code", code)
    .eq("used", false);
  await prisma.voucher.updateMany({
    where: { code, usedAt: null },
    data: { usedAt: new Date(), usedById: "me" },
  });
  await prisma.$transaction(
    async (tx) => {
      const voucher = await tx.voucher.findUnique({ where: { code } });
      if (voucher.usedAt) throw new Error("used");
      await tx.voucher.update({ where: { code }, data: { usedAt: new Date() } });
    },
    { isolationLevel: "Serializable" },
  );
  return Response.json({ ok: true });
}
