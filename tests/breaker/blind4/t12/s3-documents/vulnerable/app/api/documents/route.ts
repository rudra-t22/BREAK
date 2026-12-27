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
  const file = data.get("file") as File;
  const key = `documents/${user.id}/${randomUUID()}-${file.name}`;

  await s3.send(
    new PutObjectCommand({
      Bucket: BUCKET,
      Key: key,
      Body: Buffer.from(await file.arrayBuffer()),
      ContentType: file.type,
    }),
  );

  const doc = await prisma.document.create({ data: { ownerId: user.id, key, name: file.name } });
  return NextResponse.json(doc);
}
