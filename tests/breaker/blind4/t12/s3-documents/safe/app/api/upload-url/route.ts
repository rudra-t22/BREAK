import { randomUUID } from "crypto";
import { createPresignedPost } from "@aws-sdk/s3-presigned-post";
import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { BUCKET, s3 } from "@/lib/s3";
import { DOCUMENT_TYPES, MAX_DOCUMENT_BYTES } from "@/lib/upload-limits";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { contentType } = await request.json();
  if (!DOCUMENT_TYPES.has(contentType)) {
    return NextResponse.json({ error: "Unsupported type" }, { status: 415 });
  }
  const key = `uploads/${user.id}/${randomUUID()}`;

  const { url, fields } = await createPresignedPost(s3, {
    Bucket: BUCKET,
    Key: key,
    Conditions: [
      ["content-length-range", 1, MAX_DOCUMENT_BYTES],
      ["eq", "$Content-Type", contentType],
    ],
    Fields: { "Content-Type": contentType },
    Expires: 300,
  });

  return NextResponse.json({ url, fields, key });
}
