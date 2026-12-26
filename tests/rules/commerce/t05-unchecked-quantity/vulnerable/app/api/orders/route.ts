import { prisma } from "@/lib/prisma";
import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const { productId, quantity } = await request.json();
  const product = await prisma.product.findUnique({ where: { id: productId } });
  if (!product || !quantity || quantity > product.stock) {
    return Response.json({ message: "Not available" }, { status: 400 });
  }
  const total = product.price * quantity;
  const order = await prisma.order.create({ data: { productId, quantity, total } });
  return Response.json(order);
}

export async function PUT(request: Request) {
  const { items } = await request.json();
  if (items.length < 1) return Response.json({ message: "Empty" }, { status: 400 });
  let total = 0;
  for (const item of items) {
    const product = await prisma.product.findUnique({ where: { id: item.id } });
    total += product.price * item.quantity;
  }
  return Response.json({ total });
}

export async function PATCH(request: Request) {
  const { id, qty } = (await request.json()) as { id: string; qty: number };
  await supabase
    .from("cart_items")
    .update({ quantity: qty })
    .eq("id", id);
  return Response.json({ ok: true });
}

export async function DELETE(request: Request) {
  const body = await request.json();
  const { id, quantity = 1 } = body;
  return Response.json({ refund: PRICES[id].price * quantity });
}
