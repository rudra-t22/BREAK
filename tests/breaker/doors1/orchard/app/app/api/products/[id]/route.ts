import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { guarded, requireUser } from "@/lib/auth";
import { db } from "@/lib/db";
import { products } from "@/lib/schema";
import { productInput } from "@/lib/validation";

type Context = { params: Promise<{ id: string }> };

export async function GET(_request: Request, { params }: Context) {
  const { id } = await params;
  const [row] = await db.select().from(products).where(eq(products.id, Number(id)));
  if (!row) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json(row);
}

export const PATCH = guarded(async (request: Request, { params }: Context) => {
  await requireUser();
  const { id } = await params;
  const body = productInput.partial().parse(await request.json());
  const [row] = await db
    .update(products)
    .set(body)
    .where(eq(products.id, Number(id)))
    .returning();
  return NextResponse.json(row);
});

export async function DELETE(_request: Request, { params }: Context) {
  const { id } = await params;
  await db.update(products).set({ listed: false }).where(eq(products.id, Number(id)));
  return new NextResponse(null, { status: 204 });
}
