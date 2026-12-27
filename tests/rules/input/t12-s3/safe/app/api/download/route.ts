export async function GET() {
  const command = new GetObjectCommand({ Bucket: BUCKET, Key: "a" });
  return Response.json({ url: await getSignedUrl(s3, command) });
}
