import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const { code } = await req.json();
  await prisma.$transaction(async (tx) => {
    const voucher = await tx.voucher.findUnique({ where: { code } });
    if (!voucher || voucher.usedAt) throw new Error("used");
    await tx.voucher.update({ where: { code }, data: { usedAt: new Date() } });
  });
  return Response.json({ ok: true });
}
