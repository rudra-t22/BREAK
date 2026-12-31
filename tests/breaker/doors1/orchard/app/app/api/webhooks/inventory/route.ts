import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/lib/db";
import { products } from "@/lib/schema";

const update = z.object({ productId: z.number(), stock: z.number().int().nonnegative() });

export async function POST(request: Request) {
  const secret = process.env.INVENTORY_SECRET ?? "FAKE-inventory-not-a-key";
  if (request.headers.get("x-inventory-secret") !== secret) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const { productId, stock } = update.parse(await request.json());
  await db.update(products).set({ stock }).where(eq(products.id, productId));
  return NextResponse.json({ ok: true });
}
