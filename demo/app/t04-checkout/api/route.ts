import { db } from "../../../lib/t04/db";

// Create an order for the product
export async function POST(request: Request) {
  const { productId, price } = await request.json();
  const product = await db.product.findUnique({ where: { id: productId } });
  if (!product) {
    return Response.json({ message: "Product not found" }, { status: 404 });
  }
  const order = await db.order.create({
    data: { productId, total: price },
  });
  return Response.json({ message: `Order ${order.id}: you pay $${order.total}`, order });
}
