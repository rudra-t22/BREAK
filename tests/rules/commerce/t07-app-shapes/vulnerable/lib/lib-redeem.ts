export async function redeemCoupon(id: string) {
  const c = await prisma.coupon.findUnique({ where: { id } });
  if (c.uses >= c.maxUses) throw new Error();
  await prisma.coupon.update({ where: { id }, data: { uses: c.uses + 1 } });
}
