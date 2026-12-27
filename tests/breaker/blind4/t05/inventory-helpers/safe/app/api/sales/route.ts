import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { positiveInt } from "@/lib/quantity";
import { recordSale } from "@/lib/inventory";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { sku, qty } = await request.json();
  const product = await recordSale(user.id, sku, positiveInt(qty));
  return NextResponse.json({ stock: product.stock });
}
