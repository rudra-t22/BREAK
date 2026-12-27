const MAX_BYTES = 10 * 1024 * 1024;

export async function POST(request: Request) {
  const { contentType } = await request.json();
  if (!contentType.startsWith("image/")) return new Response("No", { status: 400 });
  const post = await createPresignedPost(s3, {
    Bucket: BUCKET,
    Key: crypto.randomUUID(),
    Conditions: [["content-length-range", 0, MAX_BYTES], ["eq", "$Content-Type", contentType]],
  });
  return Response.json(post);
}
