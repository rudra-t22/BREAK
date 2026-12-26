import { getCredit, getProduct, payWithCredit } from "../../../lib/t05/shop";

export async function POST(request: Request) {
  const { productId, quantity } = await request.json();
  const product = getProduct(productId);
  if (!product || !quantity) {
    return Response.json({ message: "Choose a product and a quantity" }, { status: 400 });
  }
  const total = product.price * quantity;
  if (!payWithCredit(total)) {
    return Response.json({ message: "Not enough credit" }, { status: 402 });
  }
  return Response.json({ message: `Paid $${total}. Credit left: $${getCredit()}` });
}
