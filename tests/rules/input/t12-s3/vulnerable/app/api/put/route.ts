export async function POST(request: Request) {
  const { fileName, fileType } = await request.json();
  const command = new PutObjectCommand({ Bucket: BUCKET, Key: `uploads/${fileName}`, ContentType: fileType });
  const url = await getSignedUrl(s3, command, { expiresIn: 300 });
  return Response.json({ url });
}
