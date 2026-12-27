import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { currentUser } from "@/lib/session";

export async function POST(req: Request) {
  const user = await currentUser();
  if (!user || user.role !== "ADMIN") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const { orderId } = await req.json();
  await prisma.order.update({
    where: { id: String(orderId), paymentMethod: "CASH" },
    data: { status: "PAID" },
  });

  return NextResponse.json({ ok: true });
}
