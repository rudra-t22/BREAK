import { prisma } from './clients.js';

/** Returns the percentage to take off, or 0 when the code can't be used. */
export async function redeemPromo(code) {
  if (!code) return 0;
  const wanted = code.trim().toUpperCase();
  // Check and count in one statement, so the last use can only be taken once
  const { count } = await prisma.promoCode.updateMany({
    where: { code: wanted, usesLeft: { gt: 0 } },
    data: { usesLeft: { decrement: 1 } },
  });
  if (count === 0) return 0;
  const promo = await prisma.promoCode.findUnique({ where: { code: wanted } });
  return promo?.percentOff ?? 0;
}
