import { randomUUID } from "crypto";
import { PutObjectCommand } from "@aws-sdk/client-s3";
import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { DOCUMENT_TYPES, MAX_DOCUMENT_BYTES } from "@/lib/upload-limits";
import { BUCKET, s3 } from "@/lib/s3";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const data = await request.formData();
  const files = data.getAll("attachments") as File[];
  if (files.length === 0 || files.length > 5) {
    return NextResponse.json({ error: "Attach 1 to 5 files" }, { status: 400 });
  }

  for (const f of files) {
    if (f.size > MAX_DOCUMENT_BYTES) {
      return NextResponse.json({ error: `${f.name} is too large` }, { status: 413 });
    }
    if (!DOCUMENT_TYPES.has(f.type)) {
      return NextResponse.json({ error: `${f.name} has an unsupported type` }, { status: 415 });
    }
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
