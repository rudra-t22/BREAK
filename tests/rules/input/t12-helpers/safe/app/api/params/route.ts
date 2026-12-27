export async function POST(request: Request) {
  const { title } = await request.json();
  const pdf = await renderToBuffer(Invoice({ title }));
  const params = { Bucket: BUCKET, Key: crypto.randomUUID(), Body: pdf };
  await s3.send(new PutObjectCommand(params));
}
