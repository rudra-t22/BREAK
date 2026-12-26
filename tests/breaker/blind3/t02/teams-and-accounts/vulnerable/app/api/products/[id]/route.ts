import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const product = await prisma.product.findUnique({
    where: { id, published: true },
    select: { id: true, name: true, description: true, priceCents: true },
  });
  return product ? NextResponse.json(product) : NextResponse.json(null, { status: 404 });
}
