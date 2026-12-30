import { prisma } from "./context";

/** Uses up a gift voucher and returns its worth in cents. */
export async function takeVoucher(code: string): Promise<number> {
  const voucher = await prisma.voucher.findUnique({ where: { code } });
  if (!voucher) return 0;
  const { count } = await prisma.voucher.updateMany({
    where: { code, spentAt: null },
    data: { spentAt: new Date() },
  });
  return count === 1 ? voucher.amount : 0;
}
