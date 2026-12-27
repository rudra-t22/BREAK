const client = new S3Client({});

export async function uploadToS3(buffer: Buffer, key: string, contentType: string) {
  await client.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: buffer, ContentType: contentType }));
}
