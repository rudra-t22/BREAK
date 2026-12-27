import { z } from "zod";
const Body = z.object({ id: z.string(), quantity: z.number().int().min(1), count: z.number().positive() });
export async function POST(req: Request) {
  const { quantity } = Body.parse(await req.json());
  await supabase.from("orders").insert({ quantity, total: product.price * quantity });
}
