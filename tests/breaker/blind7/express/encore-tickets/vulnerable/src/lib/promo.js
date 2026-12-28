import { prisma } from './clients.js';

/** Returns the percentage to take off, or 0 when the code can't be used. */
export async function redeemPromo(code) {
  if (!code) return 0;
  const promo = await prisma.promoCode.findUnique({ where: { code: code.trim().toUpperCase() } });
  if (!promo || promo.usesLeft <= 0) return 0;

  await prisma.promoCode.update({ where: { code: promo.code }, data: { usesLeft: promo.usesLeft - 1 } });
  return promo.percentOff;
}
