import { prisma } from "@/lib/prisma";
export async function POST(request: Request) {
  const { items } = (await request.json()) as { items: { id: string; quantity: number }[] };
  for (const item of items) {
    if (!Number.isInteger(item.quantity) || item.quantity < 1) {
      return Response.json({ error: "Bad quantity" }, { status: 400 });
    }
  }
  const products = await prisma.product.findMany({ where: { id: { in: items.map((i) => i.id) } } });
  const total = items.reduce((sum, i) => sum + products.find((p) => p.id === i.id)!.price * i.quantity, 0);
  return Response.json(await prisma.order.create({ data: { total } }));
}
