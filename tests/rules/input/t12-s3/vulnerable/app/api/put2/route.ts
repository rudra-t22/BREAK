export async function POST(request: Request) {
  const { size } = await request.json();
  if (size > 5_000_000) return new Response("Too big", { status: 413 });
  const url = await getSignedUrl(s3, new PutObjectCommand({ Bucket: BUCKET, Key: crypto.randomUUID(), ContentType: "image/png" }));
  return Response.json({ url });
}
