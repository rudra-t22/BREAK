import { prices } from "@/lib/prices";

export async function POST(req: Request) {
  const { lines } = (await req.json()) as { lines: { id: string; quantity: number }[] };
  if (lines.some((line) => line.quantity > 100)) {
    return Response.json({ error: "Too many" }, { status: 400 });
  }
  let total = 0;
  for (const line of lines) total += prices.unit_price * line.quantity;
  return Response.json({ total });
}
