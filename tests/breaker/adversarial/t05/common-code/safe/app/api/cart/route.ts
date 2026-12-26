import { getProduct } from "@/lib/db";

export async function POST(req: Request) {
  const body = await req.json();
  const quantity = Math.max(1, Math.floor(Number(body.quantity) || 1));
  const product = await getProduct(body.productId);
  return Response.json({ total: product.price * quantity });
}
