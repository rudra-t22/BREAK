import { prisma } from "./clients.js";

export async function claimPromo(code) {
  const promo = await prisma.promoCode.findUnique({ where: { code } });
  if (!promo) return null;
  const claimed = await prisma.promoCode.updateMany({
    where: { code, uses: { lt: promo.maxUses } },
    data: { uses: { increment: 1 } },
  });
  return claimed.count ? promo : null;
}
