import { randomUUID } from "crypto";
import { PutObjectCommand } from "@aws-sdk/client-s3";
import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { BUCKET, s3 } from "@/lib/s3";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const data = await request.formData();
  const files = data.getAll("attachments") as File[];
  if (files.length === 0 || files.length > 5) {
    return NextResponse.json({ error: "Attach 1 to 5 files" }, { status: 400 });
  }

  const keys = await Promise.all(
    files.map(async (attachment) => {
      const key = `attachments/${user.id}/${randomUUID()}`;
      const body = Buffer.from(await attachment.arrayBuffer());
      await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: body, ContentType: attachment.type }));
      return key;
    }),
  );

  return NextResponse.json({ keys });
}
