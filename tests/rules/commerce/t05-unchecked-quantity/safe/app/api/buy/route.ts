import { PRICES } from "@/lib/prices";

const ALLOWED = [1, 3, 6];

export async function POST(req: Request) {
  const { productId, quantity } = await req.json();
  if (!ALLOWED.includes(quantity)) return new Response("Bad quantity", { status: 400 });
  return Response.json({ total: PRICES[productId] * quantity });
}
