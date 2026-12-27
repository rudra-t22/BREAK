import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { currentUser } from "@/lib/auth";

const s3 = new S3Client({ region: process.env.AWS_REGION });

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return Response.json({ error: "unauthorized" }, { status: 401 });

  const formData = await request.formData();
  const attachment = formData.get("attachment") as File | null;
  if (!attachment) return Response.json({ error: "missing file" }, { status: 400 });

  const Key = `expenses/${user.id}/${attachment.name}`;
  const Body = Buffer.from(await attachment.arrayBuffer());
  await s3.send(new PutObjectCommand({ Bucket: process.env.S3_BUCKET!, Key, Body, ContentType: attachment.type }));

  return Response.json({ key: Key });
}
