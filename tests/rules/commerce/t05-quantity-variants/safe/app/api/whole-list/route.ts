import { prisma } from "@/lib/prisma";
import { prices } from "@/lib/prices";

export async function POST(req: Request) {
  const { lines } = (await req.json()) as { lines: { id: string; quantity: number }[] };
  if (lines.some((line) => !Number.isInteger(line.quantity) || line.quantity <= 0)) {
    return Response.json({ error: "Invalid cart" }, { status: 400 });
  }
  let total = 0;
  for (const line of lines) total += prices.unit_price * line.quantity;
  return Response.json({ total });
}

export async function PUT(req: Request) {
  const { code, userId } = await req.json();
  const pack = await prisma.creditPack.findUnique({ where: { code } });
  await prisma.user.update({ where: { id: userId }, data: { credits: { increment: pack.credits } } });
  return Response.json({});
}
