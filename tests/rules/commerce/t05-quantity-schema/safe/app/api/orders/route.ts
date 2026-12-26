import { z } from "zod";

const orderSchema = z.object({ id: z.string(), quantity: z.number() });

export async function POST(request: Request) {
  const { id, quantity } = orderSchema.parse(await request.json());
  if (quantity < 1) return Response.json({ message: "Wrong quantity" }, { status: 400 });
  return Response.json({ total: PRICES[id].price * quantity });
}
