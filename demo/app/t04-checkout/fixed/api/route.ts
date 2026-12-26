import { db } from "../../../../lib/t04/db";

// Fixed by hand: the browser says which product, and the server looks up what it costs.
export async function POST(request: Request) {
  const { productId } = await request.json();
  const product = await db.product.findUnique({ where: { id: productId } });
  if (!product) {
    return Response.json({ message: "Product not found" }, { status: 404 });
  }
  const order = await db.order.create({
    data: { productId, total: product.price },
  });
  return Response.json({ message: `Order ${order.id}: you pay $${order.total}`, order });
}
