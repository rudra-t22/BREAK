import { ensureOk } from "@/lib/qty";
export async function POST(req: Request) {
  const { quantity } = await req.json();
  ensureOk(quantity);
  await supabase.from("orders").insert({ quantity });
}
