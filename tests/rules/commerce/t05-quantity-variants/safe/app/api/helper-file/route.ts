import { parseQty } from "@/lib/qty";
export async function POST(req: Request) {
  const body = await req.json();
  const quantity = parseQty(body.quantity);
  const total = product.price * quantity;
  return Response.json({ total });
}
