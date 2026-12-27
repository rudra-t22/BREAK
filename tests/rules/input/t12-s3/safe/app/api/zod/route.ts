const Body = z.object({
  contentType: z.enum(["image/png", "image/jpeg"]),
  size: z.number().int().max(5_000_000),
});

export async function POST(request: Request) {
  const { contentType, size } = Body.parse(await request.json());
  const command = new PutObjectCommand({ Bucket: BUCKET, Key: crypto.randomUUID(), ContentType: contentType, ContentLength: size });
  return Response.json({ url: await getSignedUrl(s3, command) });
}
