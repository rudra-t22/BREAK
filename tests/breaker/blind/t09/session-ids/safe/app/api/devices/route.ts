import { NextResponse } from "next/server";
import { requireUser } from "@/lib/auth";
import { db } from "@/lib/db";

export async function POST() {
  const user = await requireUser();
  const device = await db.device.create({
    data: {
      userId: user.id,
      sessionToken: `dev_${crypto.randomUUID()}`,
      createdAt: new Date(),
    },
  });
  return NextResponse.json({ sessionToken: device.sessionToken });
}
