import { randomUUID } from "crypto";
import { PutObjectCommand } from "@aws-sdk/client-s3";
import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { BUCKET, s3 } from "@/lib/s3";

export async function POST(_request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const orders = await prisma.order.findMany({ where: { userId: user.id } });
  const key = `statements/${user.id}/${randomUUID()}.json`;
  await s3.send(
    new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: JSON.stringify(orders), ContentType: "application/json" }),
  );

  return NextResponse.json({ key });
}
