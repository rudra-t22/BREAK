import { db } from "@/lib/db";
import { promoClaims } from "@/lib/schema";

export async function POST(request: Request) {
  const { promoId, userId } = await request.json();
  await db.insert(promoClaims).values({ promoId, userId });
  return Response.json({ ok: true });
}
