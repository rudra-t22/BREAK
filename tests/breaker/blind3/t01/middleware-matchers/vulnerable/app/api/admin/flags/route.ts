import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET() {
  return NextResponse.json(await prisma.featureFlag.findMany());
}

export async function PUT(request: NextRequest) {
  const { key, enabled } = await request.json();
  const flag = await prisma.featureFlag.upsert({
    where: { key },
    create: { key, enabled: Boolean(enabled) },
    update: { enabled: Boolean(enabled) },
  });
  return NextResponse.json(flag);
}
