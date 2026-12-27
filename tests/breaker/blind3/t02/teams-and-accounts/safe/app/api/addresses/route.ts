import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function GET() {
  const session = await auth();
  if (!session) return NextResponse.json([], { status: 401 });

  const addresses = await prisma.address.findMany({ where: { userId: session.user.id } });
  return NextResponse.json(addresses);
}
