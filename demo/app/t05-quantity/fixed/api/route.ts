import { z } from "zod";
import { getCredit, getProduct, payWithCredit } from "../../../../lib/t05/shop";

// Fixed by hand: only whole quantities from 1 to 100 get past this schema.
const orderSchema = z.object({
  productId: z.string(),
  quantity: z.number().int().min(1).max(100),
});

export async function POST(request: Request) {
  const order = orderSchema.safeParse(await request.json());
  const product = order.success && getProduct(order.data.productId);
  if (!product) {
    return Response.json({ message: "Choose a product and a quantity" }, { status: 400 });
  }
  const total = product.price * order.data.quantity;
  if (!payWithCredit(total)) {
    return Response.json({ message: "Not enough credit" }, { status: 402 });
  }
  return Response.json({ message: `Paid $${total}. Credit left: $${getCredit()}` });
}
