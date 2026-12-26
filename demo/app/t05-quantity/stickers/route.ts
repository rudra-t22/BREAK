import { z } from "zod";
import { getCredit, getProduct, payWithCredit } from "../../../lib/t05/shop";

const orderSchema = z.object({
  productId: z.string(),
  quantity: z.number(),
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
