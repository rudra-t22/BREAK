import { NextResponse } from "next/server";
import { priceCart } from "@/lib/menu";
import { prisma } from "@/lib/prisma";
import { currentUser } from "@/lib/session";

export async function POST(req: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { items, address, paymentIntentId } = await req.json();
  const totalCents = await priceCart(items);

  const order = await prisma.order.create({
    data: {
      userId: user.id,
      address,
      totalCents,
      paymentIntentId,
      paymentMethod: "CARD",
      status: paymentIntentId ? "PAID" : "PENDING",
    },
  });

  return NextResponse.json(order);
}
