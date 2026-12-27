import { getProduct } from "@/lib/db";
import { checkStock } from "@/lib/stock";

export async function POST(req: Request) {
  const { id, quantity } = await req.json();
  const product = await getProduct(id);
  await checkStock(id, quantity);
  return Response.json({ total: product.price * quantity });
}
