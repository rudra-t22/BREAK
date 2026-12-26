import { db } from "@/lib/db";
import { couponRedemptions } from "@/lib/schema";

export async function POST(req: Request) {
  const { couponId, userId } = await req.json();
  await db.insert(couponRedemptions).values({ couponId, userId });
  return Response.json({ ok: true });
}
