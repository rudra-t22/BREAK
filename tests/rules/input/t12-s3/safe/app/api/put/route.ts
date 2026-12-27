const ALLOWED = ["image/png", "image/jpeg"];
const MAX = 5 * 1024 * 1024;

export async function POST(request: Request) {
  const { fileType, fileSize } = await request.json();
  if (!ALLOWED.includes(fileType) || fileSize > MAX) return new Response("No", { status: 400 });
  const command = new PutObjectCommand({ Bucket: BUCKET, Key: crypto.randomUUID(), ContentType: fileType, ContentLength: fileSize });
  return Response.json({ url: await getSignedUrl(s3, command) });
}
