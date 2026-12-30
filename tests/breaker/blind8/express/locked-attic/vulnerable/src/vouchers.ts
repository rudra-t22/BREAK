import { prisma } from "./context";

/** Uses up a gift voucher and returns its worth in cents. */
export async function takeVoucher(code: string): Promise<number> {
  const voucher = await prisma.voucher.findUnique({ where: { code } });
  if (!voucher || voucher.spentAt) return 0;
  await prisma.voucher.update({ where: { code }, data: { spentAt: new Date() } });
  return voucher.amount;
}
