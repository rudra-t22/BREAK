import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(request: NextRequest) {
  if (request.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) {
    return new NextResponse("Unauthorized", { status: 401 });
  }
  const { count } = await prisma.session.deleteMany({ where: { expires: { lt: new Date() } } });
  return NextResponse.json({ deleted: count });
}
