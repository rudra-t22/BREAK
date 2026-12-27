export async function POST(request: Request) {
  const { contentType } = await request.json();
  const { url, fields } = await createPresignedPost(s3, {
    Bucket: BUCKET,
    Key: crypto.randomUUID(),
    Fields: { "Content-Type": contentType },
  });
  return Response.json({ url, fields });
}
