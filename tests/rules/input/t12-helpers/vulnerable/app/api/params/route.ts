export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  const buffer = Buffer.from(await file.arrayBuffer());
  const params = { Bucket: BUCKET, Key: file.name, Body: buffer };
  await s3.send(new PutObjectCommand(params));
}
