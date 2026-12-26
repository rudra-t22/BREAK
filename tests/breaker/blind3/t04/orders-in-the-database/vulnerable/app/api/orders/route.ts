import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const body = await req.json();
  const order = await prisma.order.create({
    data: {
      userId: session.user.id,
      status: "PENDING",
      shippingName: body.shippingName,
      total: body.total,
    },
  });
  return NextResponse.json(order, { status: 201 });
}
