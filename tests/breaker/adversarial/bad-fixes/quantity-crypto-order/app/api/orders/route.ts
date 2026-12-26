import { NextResponse } from "next/server";
import { orderSchema } from "@/lib/schemas";
import { placeOrder } from "@/lib/broker";

export async function POST(req: Request) {
  const parsed = orderSchema.safeParse(await req.json());
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid order" }, { status: 400 });
  }
  return NextResponse.json(await placeOrder(parsed.data));
}
