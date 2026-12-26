import { NextRequest, NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function GET(request: NextRequest) {
  const email = request.nextUrl.searchParams.get("email") ?? "";
  await db.subscriber.updateMany({ where: { email }, data: { active: false } });
  return NextResponse.json({ message: `${email} has been unsubscribed` });
}
