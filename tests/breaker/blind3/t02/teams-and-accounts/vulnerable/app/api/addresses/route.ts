import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(request: NextRequest) {
  const userId = request.nextUrl.searchParams.get("userId");
  if (!userId) return NextResponse.json([], { status: 400 });

  const addresses = await prisma.address.findMany({ where: { userId } });
  return NextResponse.json(addresses);
}
