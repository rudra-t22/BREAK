import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(req: NextRequest) {
  const coupon = await prisma.coupon.findUnique({
    where: { code: req.nextUrl.searchParams.get("code") ?? "" },
  });
  const valid = Boolean(coupon?.active && coupon.usedCount < coupon.maxUses);
  return NextResponse.json({ valid, percentOff: valid ? coupon!.percentOff : 0 });
}
