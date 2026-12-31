import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { guarded, requireFarmMember, requireRole } from "@/lib/auth";
import { db } from "@/lib/db";
import { products } from "@/lib/schema";
import { productInput } from "@/lib/validation";

export async function GET() {
  const rows = await db.select().from(products).where(eq(products.listed, true));
  return NextResponse.json(rows);
}

export const POST = guarded(async (request: Request) => {
  await requireRole("grower");
  const membership = await requireFarmMember();
  const body = productInput.parse(await request.json());
  const [row] = await db
    .insert(products)
    .values({ ...body, farmId: membership.farmId })
    .returning();
  return NextResponse.json(row, { status: 201 });
});
