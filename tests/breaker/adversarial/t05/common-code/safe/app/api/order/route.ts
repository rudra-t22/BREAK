import { getProduct } from "@/lib/db";

export async function POST(req: Request) {
  const { items } = await req.json();
  if (!items.every((i: any) => Number.isInteger(i.quantity) && i.quantity > 0)) {
    return new Response("Bad cart", { status: 400 });
  }
  let total = 0;
  for (const item of items) {
    const product = await getProduct(item.id);
    total += product.price * item.quantity;
  }
  return Response.json({ total });
}
