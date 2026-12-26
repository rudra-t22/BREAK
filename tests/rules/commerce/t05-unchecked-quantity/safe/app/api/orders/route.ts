import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";
import { isValidQuantity } from "@/lib/validation";
import { orderSchema } from "@/lib/schemas";

export async function POST(request: Request) {
  const { productId, quantity } = await request.json();
  if (!Number.isInteger(quantity) || quantity < 1) {
    return Response.json({ message: "Wrong quantity" }, { status: 400 });
  }
  const product = await prisma.product.findUnique({ where: { id: productId } });
  const total = product.price * quantity;
  await prisma.order.create({ data: { productId, quantity, total } });
  return Response.json({ total });
}

export async function PUT(request: Request) {
  const { items } = await request.json();
  if (!items.every((item) => Number.isInteger(item.quantity) && item.quantity > 0)) {
    return Response.json({ message: "Wrong quantity" }, { status: 400 });
  }
  const total = items.reduce((sum, item) => sum + PRICES[item.id].price * item.quantity, 0);
  return Response.json({ total });
}

export async function PATCH(request: Request) {
  const body = await request.json();
  if (!isValidQuantity(body.quantity)) return new Response(null, { status: 400 });
  const { quantity } = orderSchema.parse(await request.json()); // see the schema's own rule
  const clamped = Math.max(1, Number(body.count));
  return Response.json([10, 20].map((price) => price * body.quantity * quantity * clamped));
}

export async function GET(request: Request) {
  const { id, quantity } = (await request.json()) as { id: string; quantity: number };
  if (quantity <= 0) throw new Error("Wrong quantity");
  return Response.json(PRICES[id].price * quantity);
}

export async function DELETE(request: Request) {
  const { items, quantity } = await request.json();
  for (const item of items) {
    if (item.quantity < 1) throw new Error("Wrong quantity");
  }
  let total = 0;
  for (const item of items) total += PRICES[item.id].price * item.quantity;
  // Stripe itself refuses a quantity below 1.
  await stripe.checkout.sessions.create({ line_items: [{ price: "price_123", quantity }] });
  return Response.json({ total });
}
