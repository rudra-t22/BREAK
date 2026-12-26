import { S3Client, PutObjectCommand } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

const s3 = new S3Client({});

export async function POST(request: Request) {
  const { filename, contentType } = await request.json();
  const command = new PutObjectCommand({ Bucket: process.env.BUCKET!, Key: filename, ContentType: contentType });
  return Response.json({ url: await getSignedUrl(s3, command, { expiresIn: 60 }) });
}
