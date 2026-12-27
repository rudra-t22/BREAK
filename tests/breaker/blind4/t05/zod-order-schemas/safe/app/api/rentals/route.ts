import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { rentalSchema } from "@/lib/schemas";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { itemId, days } = rentalSchema.parse(await request.json());
  const item = await prisma.rentalItem.findUniqueOrThrow({ where: { id: itemId } });

  const rental = await prisma.rental.create({
    data: { renterId: user.id, itemId, days, totalCents: item.dailyRateCents * days },
  });

  return NextResponse.json(rental);
}
