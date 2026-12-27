import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { currentUser } from "@/lib/auth";

const s3 = new S3Client({ region: process.env.AWS_REGION });

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return Response.json({ error: "unauthorized" }, { status: 401 });

  const formData = await request.formData();
  const attachment = formData.get("attachment") as File | null;
  if (!attachment) return Response.json({ error: "missing file" }, { status: 400 });
  if (attachment.type !== "application/pdf" && attachment.type !== "image/jpeg") {
    return Response.json({ error: "PDF or JPEG only" }, { status: 415 });
  }
  if (attachment.size > 10_000_000) return Response.json({ error: "too large" }, { status: 413 });

  const Key = `expenses/${user.id}/${crypto.randomUUID()}`;
  const Body = Buffer.from(await attachment.arrayBuffer());
  await s3.send(new PutObjectCommand({ Bucket: process.env.S3_BUCKET!, Key, Body, ContentType: attachment.type }));

  return Response.json({ key: Key });
}
